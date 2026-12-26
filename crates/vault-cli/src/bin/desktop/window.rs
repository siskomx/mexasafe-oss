//! Native resource launcher. The installed service owns all document access.

#[path = "backup_copies.rs"]
pub(crate) mod backup_copies;
#[path = "dashboard_session.rs"]
mod dashboard_session;
#[path = "managed_review.rs"]
mod managed_review;
#[path = "sql_server.rs"]
mod sql_server;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    process::ExitCode,
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use vault_cli::{
    FolderIntakeError, OpenStatusError, ServiceStatusError, association_requests, cancel_open,
    enrollment_requests::{self, Receipt as EnrollmentReceipt},
    identifier, inspect_open_receipt, inventory_requests, lock_open, lock_sign_in,
    migration_link::{
        Shortcut, open_explorer_vault, open_original_folder, reveal, write_protected_file,
        write_published,
    },
    probe_service_status,
    recovery_requests::{self, Scope as RecoveryScope},
    request_backup_verification, request_database_resources, request_export,
    request_host_snapshot_state, request_metadata_profiles, request_metadata_resources,
    request_profiles, request_resources, request_shared_browse, request_shared_profiles,
    request_vault_activity,
    restore_requests::Receipt as FileReceipt,
    resume_edit_checkpoint,
    setup_requests::{
        check_folder_view, folder_capacity_message, inspect_state, review_folder_inventory,
        start_folder, start_setup,
    },
    sharing_requests::{Receipt as SharingReceipt, exchange as exchange_share},
    submit_application, submit_database_open, submit_folder, submit_host_snapshot, submit_metadata,
    submit_migrated_folder_with_outcome, submit_scoped_explorer_migrated_folder,
    submit_shared_view, submit_versioned_workspace_handoff, workspace_handoff_profiles,
};
use vault_protocol::{
    ProfileId, RequestId, ResourceId, VaultId, VersionId,
    broker::{
        Mode, OpenCancellation, OpenObservation, OpenReceipt, OpenState, activity,
        app_review as broker_app_review,
        catalog::{self as broker_catalog, SetupKind, SetupRequest},
        delete, domain_review, export,
        import::{self, Kind},
        inventory::Summary,
        profiles, protected_backup, protected_history, protected_policy, protected_release,
        recovery as recovery_protocol, resources, share,
    },
    database::Access,
    folder::selection::Handoff as FolderHandoff,
    prompt::export::MAX_DESTINATION_BYTES,
    windows::{
        MIN_SECURITY_KEY_API_VERSION, UpdateReview, reviewed_update, security_key_api_version,
    },
};
use windows_sys::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleW,
        SystemServices::{SS_CENTER, SS_NOPREFIX},
    },
    UI::{
        Controls::{
            BST_CHECKED, BST_UNCHECKED, EM_SETLIMITTEXT, TASKDIALOG_BUTTON, TASKDIALOGCONFIG,
            TASKDIALOGCONFIG_1, TD_WARNING_ICON, TDCBF_CLOSE_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
            TaskDialogIndirect,
        },
        Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled, SetFocus},
        WindowsAndMessaging::*,
    },
};
use windows_sys::core::w;

use super::{
    FolderLaunch, FolderLaunchScope, FolderPresentation, Startup, appearance, dialogs, enrollment,
    file_actions, file_copy, first_import, recovery, sharing,
};

#[cfg(all(debug_assertions, feature = "desktop-demo"))]
#[path = "demo.rs"]
mod demo;

const VAULT_FIELD: u16 = 100;
const RESOURCE_FIELD: u16 = 101;
const VIEW_BUTTON: u16 = 102;
const EDIT_BUTTON: u16 = 103;
const STATUS_LABEL: u16 = 104;
const RESOURCE_LIST: u16 = 105;
const BROWSE_BUTTON: u16 = 106;
const NEXT_BUTTON: u16 = 107;
const OPEN_STATUS_LABEL: u16 = 108;
const CANCEL_BUTTON: u16 = 109;
const VERSION_FIELD: u16 = 110;
const DESTINATION_FIELD: u16 = 111;
const EXPORT_BUTTON: u16 = 112;
const EXPORT_STATUS_BUTTON: u16 = 113;
const EXPORT_STATUS_LABEL: u16 = 114;
const PROFILE_PICKER: u16 = 115;
const PROFILES_BUTTON: u16 = 116;
const NEXT_PROFILES_BUTTON: u16 = 117;
const METADATA_MODE: u16 = 118;
const APP_AVAILABILITY_LABEL: u16 = 119;
const METADATA_LIST: u16 = 120;
const FOLDER_BUTTON: u16 = 121;
const MIGRATION_MENU: u16 = 122;
const SHARING_MENU: u16 = 123;
const SHARING_RECIPIENTS_MENU: u16 = 200;
const MANAGED_REVIEW_MENU: u16 = 201;
const SQL_SERVER_MENU: u16 = 202;
const SECURITY_KEYS_MENU: u16 = 124;
const FILE_IMPORT_MENU: u16 = 125;
const RESTORE_STATUS_MENU: u16 = 126;
const DELETE_FILE_MENU: u16 = 127;
const DELETE_STATUS_MENU: u16 = 128;
const RESTORE_DELETED_MENU: u16 = 129;
const DATABASE_MENU: u16 = 130;
const HOST_FILE_MENU: u16 = 131;
const OPEN_SHARED_MENU: u16 = 132;
const BROWSE_SHARED_MENU: u16 = 133;
const SERVICE_STATUS_MENU: u16 = 134;
const APP_REQUIREMENTS_BUTTON: u16 = 135;
const ADD_FILES_MENU: u16 = 136;
const COPY_STATUS_MENU: u16 = 137;
const EXPORT_DESTINATION_BUTTON: u16 = 138;
const LOCK_BUTTON: u16 = 139;
const LOCK_STATUS_LABEL: u16 = 140;
const VAULT_ACTIVITY_BUTTON: u16 = 141;
const UPDATE_DETAILS_MENU: u16 = 142;
const FILE_SHORTCUT_MENU: u16 = 143;
const WORKSPACE_HANDOFF_MENU: u16 = 144;
const VAULT_BACKUP_MENU: u16 = 145;
const HANDOFF_STATUS_LABEL: u16 = 146;
const CANCEL_HANDOFF_BUTTON: u16 = 147;
const RESUME_EDIT_MENU: u16 = 148;
const CHOOSE_VAULT: u16 = 149;
const SERVICE_HEADING: u16 = 150;
const SERVICE_LOCKED: u16 = 151;
const SERVICE_GUIDANCE: u16 = 152;
const SERVICE_DIAGNOSTIC: u16 = 153;
const SERVICE_RETRY: u16 = 154;
const SERVICE_COPY: u16 = 155;
const SERVICE_RECOVERY: u16 = 203;
const FOLDER_RETURNED: &str =
    "The files were returned to their original folder. Sealed history is retained.";
const FOLDER_RETURNING: &str = "Returning the files to their original folder. Select Stop protecting a folder again to check progress.";
const BACKUP_NOT_SET_UP: &str =
    "Backups are not set up on this PC yet. An administrator sets them up with mexasafe-setup.";
const LOCK_CLOSED: &str = "Vault locked. Unlock to open protected files again.";
const FOLDER_NOT_INITIALIZED: &str =
    "This folder is not set up yet. Select Manage folders, then Finish setting up a folder.";
const VAULT_HEADING: u16 = 156;
const IMPORT_FILES: u16 = 157;
const EXPORT_HEADING: u16 = 158;
const MANAGE_VAULT: u16 = 159;
const VAULT_ID_LABEL: u16 = 160;
const RESOURCE_ID_LABEL: u16 = 161;
const VERSION_ID_LABEL: u16 = 162;
const DESTINATION_LABEL: u16 = 163;
const VAULT_SUBTITLE: u16 = 164;
const FILE_COLUMN: u16 = 165;
const ACCESS_COLUMN: u16 = 166;
const UNLOCK_NAMES: u16 = 167;
const LOCKED_HEADING: u16 = 168;
const LOCKED_GUIDANCE: u16 = 169;
const LOCKED_UNLOCK: u16 = 170;
const LOCKED_RECOVERY: u16 = 171;
const SESSION_DETAILS: u16 = 172;
const ADVANCED_VAULT_OPTIONS: u16 = 173;
const MANAGED_AUDIT: u16 = 174;
const DOMAIN_REVIEW: u16 = 175;
const CREATE_MEXASAFE_FOLDER: u16 = 176;
const ADD_APPROVED_APP: u16 = 177;
const LOCKED_FOLDER_SETUP: u16 = 178;
const OPEN_EXPLORER: u16 = 179;
const APP_REVIEW_STATUS: u16 = 180;
const OPEN_IMPORTED_FOLDERS: u16 = 181;
const SET_UP_MEXASAFE_FOLDER: u16 = 183;
const ABOUT_MENU: u16 = 184;
const PROTECTED_RESTORE: u16 = 185;
const DASHBOARD_LOCK_STATE: u16 = 186;
const DASHBOARD_UNLOCK: u16 = 187;
const DASHBOARD_LOCK: u16 = 188;
const DASHBOARD_BACKUP: u16 = 189;
const DASHBOARD_STOP: u16 = 190;
const DASHBOARD_FOLDERS_LABEL: u16 = 191;
const DASHBOARD_FOLDERS: u16 = 192;
const DASHBOARD_PROGRAMS_LABEL: u16 = 193;
const DASHBOARD_PROGRAMS: u16 = 194;
const DASHBOARD_STATUS: u16 = 195;
const DASHBOARD_MORE: u16 = 196;
const DASHBOARD_EDIT_FOLDERS: u16 = 197;
const DASHBOARD_EDIT_PROGRAMS: u16 = 198;
const DASHBOARD_RECOVERY: u16 = 199;
#[path = "home.rs"]
pub(crate) mod home;
use home::{
    BACKUPS, BUSINESS, FOLDERS, HEALTH, HELP, HOME, IDLE, KEYS, LANGUAGE, RECOVERY, SETTINGS,
    SETUP, SPIKE, THEME,
};
const DASHBOARD_CONTROLS: [u16; 27] = [
    HOME,
    FOLDERS,
    RECOVERY,
    BACKUPS,
    SETTINGS,
    HEALTH,
    HELP,
    LANGUAGE,
    THEME,
    IDLE,
    KEYS,
    BUSINESS,
    SPIKE,
    SETUP,
    DASHBOARD_LOCK_STATE,
    DASHBOARD_UNLOCK,
    DASHBOARD_LOCK,
    PROTECTED_RESTORE,
    DASHBOARD_BACKUP,
    DASHBOARD_STOP,
    DASHBOARD_FOLDERS_LABEL,
    DASHBOARD_FOLDERS,
    DASHBOARD_PROGRAMS_LABEL,
    DASHBOARD_PROGRAMS,
    DASHBOARD_EDIT_FOLDERS,
    DASHBOARD_EDIT_PROGRAMS,
    DASHBOARD_RECOVERY,
];
const LOCKED_CONTROLS: [u16; 5] = [
    LOCKED_HEADING,
    LOCKED_GUIDANCE,
    LOCKED_UNLOCK,
    LOCKED_RECOVERY,
    LOCKED_FOLDER_SETUP,
];
/// First-release (ADR 0801) items of the Manage vault menu.
fn release_menu() -> [(u16, *const u16); 4] {
    [
        (
            OPEN_EXPLORER,
            localized_wide!("Open in File &Explorer", "Abrir en el &Explorador"),
        ),
        (
            SECURITY_KEYS_MENU,
            localized_wide!("Security &keys…", "&Llaves de seguridad…"),
        ),
        (
            VAULT_BACKUP_MENU,
            localized_wide!("Back &up vault…", "&Respaldar bóveda…"),
        ),
        (
            SERVICE_STATUS_MENU,
            localized_wide!("Service statu&s…", "Estado del &servicio…"),
        ),
    ]
}
/// Everything else, kept reachable under Manage vault → More. An ID of 0
/// draws a separator between related groups.
fn more_menu() -> [(u16, *const u16); 5] {
    [
        (
            MANAGE_VAULT,
            localized_wide!("Folders and &programs…", "Carpetas y &programas…"),
        ),
        (
            CHOOSE_VAULT,
            localized_wide!("Choose &vault…", "Elegir &bóveda…"),
        ),
        (
            VAULT_ACTIVITY_BUTTON,
            localized_wide!("Vault activit&y…", "Actividad de la b&óveda…"),
        ),
        (
            UPDATE_DETAILS_MENU,
            localized_wide!("Release update detail&s…", "Detalles de la actuali&zación…"),
        ),
        (
            ADVANCED_VAULT_OPTIONS,
            localized_wide!("Ad&vanced options…", "Opcione&s avanzadas…"),
        ),
    ]
}
/// The earlier file-by-file vault. It works on copies, so it stays apart from
/// protected folders, under More → Single files (older).
fn single_file_menu() -> [(u16, *const u16); 18] {
    [
        (
            BROWSE_BUTTON,
            localized_wide!("&Refresh files", "&Actualizar archivos"),
        ),
        (0, null()),
        (
            IMPORT_FILES,
            localized_wide!("&Import files…", "&Importar archivos…"),
        ),
        (
            MIGRATION_MENU,
            localized_wide!(
                "Import a copy of an e&xisting folder…",
                "Importar una copia de una carpeta e&xistente…"
            ),
        ),
        (
            FILE_IMPORT_MENU,
            localized_wide!(
                "Set up the &Mexasafe folder…",
                "Configurar la carpeta &Mexasafe…"
            ),
        ),
        (
            COPY_STATUS_MENU,
            localized_wide!(
                "Check import &status…",
                "Consultar estado de la impor&tación…"
            ),
        ),
        (0, null()),
        (
            RESUME_EDIT_MENU,
            localized_wide!("Resume &editing…", "&Reanudar edición…"),
        ),
        (
            RESTORE_DELETED_MENU,
            localized_wide!("Restore &deleted file…", "Restaurar archivo elimina&do…"),
        ),
        (
            RESTORE_STATUS_MENU,
            localized_wide!(
                "Check res&tore status…",
                "Consultar estado de la resta&uración…"
            ),
        ),
        (0, null()),
        (
            DELETE_FILE_MENU,
            localized_wide!("Delete from vau&lt…", "E&liminar de la bóveda…"),
        ),
        (
            DELETE_STATUS_MENU,
            localized_wide!(
                "Check deletion stat&us…",
                "Consultar estado de la elimina&ción…"
            ),
        ),
        (0, null()),
        (
            FILE_SHORTCUT_MENU,
            localized_wide!(
                "Create file s&hortcut…",
                "Crear acceso directo al arc&hivo…"
            ),
        ),
        (
            APP_REQUIREMENTS_BUTTON,
            localized_wide!("Programs for this fil&e…", "Programas para este archi&vo…"),
        ),
        (
            PROFILES_BUTTON,
            localized_wide!(
                "Refresh allowed pro&grams",
                "Actualizar pro&gramas permitidos"
            ),
        ),
        (
            NEXT_PROFILES_BUTTON,
            localized_wide!(
                "Next allowed programs page",
                "Página siguie&nte de programas permitidos"
            ),
        ),
    ]
}
/// Sharing and database commands, grouped under More → Sharing and databases.
fn sharing_database_menu() -> [(u16, *const u16); 7] {
    [
        (
            SHARING_RECIPIENTS_MENU,
            localized_wide!("&Sharing…", "&Uso compartido…"),
        ),
        (
            MANAGED_REVIEW_MENU,
            localized_wide!(
                "Domain administrators and policy &history…",
                "Administradores del dominio e &historial de directivas…"
            ),
        ),
        (
            DATABASE_MENU,
            localized_wide!("&Database access…", "Acceso a &bases de datos…"),
        ),
        (
            SQL_SERVER_MENU,
            localized_wide!("SQL Server operations…", "Operaciones de S&QL Server…"),
        ),
        (
            HOST_FILE_MENU,
            localized_wide!("&Host selected file…", "&Alojar el archivo seleccionado…"),
        ),
        (
            OPEN_SHARED_MENU,
            localized_wide!("Open &shared file…", "Abrir archivo co&mpartido…"),
        ),
        (
            BROWSE_SHARED_MENU,
            localized_wide!(
                "Connect to a shared &vault…",
                "&Conectar a una bóveda compartida…"
            ),
        ),
    ]
}
const WINDOW_WIDTH: i32 = 718;
const VAULT_HEIGHT: i32 = 570;
const OPTIONS_HEIGHT: i32 = 723;
const SERVICE_HEIGHT: i32 = 365;
const VAULT_OPTION_CONTROLS: [u16; 14] = [
    VAULT_ID_LABEL,
    VAULT_FIELD,
    RESOURCE_ID_LABEL,
    RESOURCE_FIELD,
    METADATA_MODE,
    EXPORT_HEADING,
    VERSION_ID_LABEL,
    VERSION_FIELD,
    DESTINATION_LABEL,
    DESTINATION_FIELD,
    EXPORT_DESTINATION_BUTTON,
    EXPORT_BUTTON,
    EXPORT_STATUS_BUTTON,
    EXPORT_STATUS_LABEL,
];
const SERVICE_CONTROLS: [u16; 7] = [
    SERVICE_HEADING,
    SERVICE_LOCKED,
    SERVICE_GUIDANCE,
    SERVICE_DIAGNOSTIC,
    SERVICE_RETRY,
    SERVICE_COPY,
    SERVICE_RECOVERY,
];

struct ServicePage {
    problem: ServiceStatusError,
    visible_controls: Vec<HWND>,
    menu: HMENU,
}
const VAULT_MENU_POSITION: u32 = 0;
const POLL_TIMER: usize = 1;
const OPEN_TIMER: usize = 2;
const LOCK_TIMER: usize = 3;
const FOLDER_HANDOFF_TIMER: usize = 4;
const DASHBOARD_SESSION_TIMER: usize = 5;
const BACKUP_TIMER: usize = 6;
const RESTORE_TIMER: usize = 7;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CollectionSetupEntry {
    ManageFolders,
    OfferRecovery,
    ChooseRecoveryPackage,
}

enum Completed {
    ServiceChecked(Result<u32, ServiceStatusError>),
    LocalVaults(broker_catalog::Page, VaultChoice),
    ExplorerSetup(VaultId),
    SetupCollections {
        request: SetupRequest,
        page: broker_catalog::Page,
        entry: CollectionSetupEntry,
    },
    VaultActivity(VaultId, Vec<activity::Entry>, Option<UpdateReview>),
    ManagedAudit {
        vault: VaultId,
        delivery: Result<activity::DeliveryStatus, &'static str>,
        entries: Result<Vec<activity::Entry>, &'static str>,
    },
    DomainReview(
        domain_review::Request,
        Result<domain_review::Page, &'static str>,
    ),
    PolicyRevision(VaultId, Result<domain_review::Revision, &'static str>),
    ManagedReview(managed_review::ResultPage),
    ProtectedBackup(VaultId, vault_protocol::broker::restore::State),
    BackupDestination(VaultId, Option<String>),
    RestorePreview(RestorePreview),
    BackupCurrent,
    BackupCopies(String),
    BackupCopied(String),
    BackupVerified(String),
    BackupHistory(VaultId, Vec<backup_copies::CopyInfo>),
    ProtectedHistory(OpenReceipt, String, protected_history::Page),
    HistoryContents(Checkpoint, protected_history::Contents),
    ProtectedRelease(protected_release::Target, protected_release::State),
    /// Policy rows and, after a restore on this PC, when it was verified.
    DashboardPolicy(
        VaultId,
        Vec<protected_policy::Row>,
        Option<u64>,
        home::SetupState,
    ),
    EnrollmentNeeded(VaultId),
    RecoverySetup(u32),
    DashboardPolicyEdit(VaultId, vault_protocol::broker::restore::State),
    ProtectedRestore(
        OpenReceipt,
        Option<RequestId>,
        Result<vault_protocol::broker::restore::State, &'static str>,
    ),
    DatabaseRecovery(VaultId, Result<Option<u64>, &'static str>),
    UpdateDetails(UpdateReview),
    Open {
        receipt: OpenReceipt,
        subject: OpenSubject,
    },
    HandoffOpen {
        receipt: OpenReceipt,
        subject: OpenSubject,
        app: String,
        mode: Mode,
    },
    Databases {
        vault: VaultId,
        access: Access,
        page: resources::Page,
    },
    DatabasePermissions {
        vault: VaultId,
        database: dialogs::DatabasePermissions,
    },
    Resources {
        vault: VaultId,
        metadata: bool,
        page: resources::Page,
    },
    Profiles {
        request: profiles::Request,
        metadata: bool,
        page: profiles::Page,
        picker: Option<ProfilePicker>,
    },
    AppRequirements(profiles::Request, Result<profiles::Page, &'static str>),
    AppReviewDraft(VaultId, vault_cli::app_review::Scope, String),
    FolderAppReviewReady(
        VaultId,
        broker_app_review::Candidate<String>,
        Option<String>,
    ),
    FolderAppReviews(
        VaultId,
        Option<[u8; 16]>,
        Vec<broker_app_review::Entry>,
        BTreeMap<[u8; 16], String>,
        Option<RequestId>,
    ),
    FolderAppReviewQueued(VaultId, [u8; 16]),
    AppReviewFolders(VaultId, Vec<(SetupRequest, broker_catalog::Page)>),
    AppReviewReady(profiles::Request),
    WorkspaceHandoffProfiles {
        source: OpenReceipt,
        subject: OpenSubject,
        page: profiles::WorkspaceHandoffPage,
    },
    SharedProfiles {
        request: profiles::Request,
        page: profiles::Page,
        choose_app: bool,
    },
    SharedFiles {
        request: resources::Request,
        origin: Option<VaultId>,
        ticket: vault_protocol::RequestId,
        page: vault_protocol::broker::shared_browse::Page,
    },
    SharedBrowseDisconnected(VaultId),
    Export {
        vault: VaultId,
        receipt: export::Receipt,
    },
    MigrationReview {
        folder: FolderLaunch,
        review: MigrationReview,
    },
    MigrationShortcut(FolderLaunch, std::path::PathBuf),
    FileShortcut(std::path::PathBuf),
    ShortcutShown(std::path::PathBuf, Result<(), &'static str>),
    ExplorerOpened,
    OriginalFolderOpened,
    Sharing {
        receipt: SharingReceipt,
        owner_scope: Option<share::Invitation>,
    },
    Hosting {
        vault: VaultId,
        file: ResourceId,
        state: OpenState,
    },
    Enrollment {
        receipt: EnrollmentReceipt,
        vault: Option<VaultId>,
        local_setup: bool,
    },
    KeyMonitoring(VaultId, Result<bool, &'static str>),
    ConnectedKeys(
        KeyAssociationScope,
        Result<Vec<enrollment::ConnectedKey>, &'static str>,
    ),
    KeyAssociated(KeyAssociationScope),
    FileAction(file_actions::Kind, FileReceipt, Option<VaultId>),
    Recovery {
        scope: RecoveryScope,
        result: Result<recovery_protocol::State, &'static str>,
        already_locked: bool,
    },
    FirstImport {
        scope: first_import::Scope,
        state: import::State,
        source: Option<String>,
    },
    DedicatedSetup {
        scope: first_import::Scope,
        state: import::State,
        choose_recovery_package: bool,
    },
    FileCopies(file_copy::BatchReceipt),
}

#[derive(Default)]
struct MigrationSource {
    submitted_path: Option<String>,
    scan: Option<(String, Result<import::FolderInventory, &'static str>)>,
}

impl MigrationSource {
    fn original_location(&self) -> Option<&str> {
        match &self.scan {
            Some((path, Ok(inventory))) if inventory.matches_approved => Some(path),
            Some(_) => None,
            None => self.submitted_path.as_deref(),
        }
    }

    fn review_failed(&self) -> bool {
        self.scan
            .as_ref()
            .is_some_and(|(_, scan)| !matches!(scan, Ok(summary) if summary.matches_approved))
    }

    fn resume_path(self) -> Option<String> {
        match self.scan {
            Some((path, Ok(summary))) if summary.matches_approved => Some(path),
            Some(_) => None,
            None => self.submitted_path,
        }
    }

    fn append_inventory(&self, content: &mut String) {
        if let Some((path, inventory)) = &self.scan {
            let summary = match inventory {
                Ok(summary) => format!("{} entries · {} bytes", summary.entries, summary.bytes),
                Err(reason) => format!("Inventory unconfirmed. {reason}"),
            };
            content.push_str(&format!("\n\nSelected folder inventory\n{path}\n{summary}"));
            match inventory {
                Ok(summary) if summary.matches_approved => {
                    content.push_str("\nThis scan matches the inventory reviewed for migration.");
                }
                Ok(_) => {
                    content.push_str("\nThis scan differs from the inventory approved for migration. The folder or its contents may have changed.");
                }
                _ => {}
            }
        }
    }
}

enum MigrationReview {
    Verified {
        view: Result<(), &'static str>,
        source: MigrationSource,
    },
    Resume {
        staged_verified: bool,
        source: MigrationSource,
    },
    Missing,
    Unconfirmed,
    Inventory {
        source: String,
        summary: Summary,
        permissions: Option<String>,
    },
    InventoryBlocked {
        source: String,
        reason: String,
    },
    ReadinessBlocked {
        source: String,
        reviewed: Option<Summary>,
        reason: &'static str,
    },
}

enum MigrationAction {
    AnotherFolder,
    Close,
    Open,
    Shortcut,
    Start,
    Rescan,
    RetryReadiness,
    RefreshStatus,
    Resume,
    Continue,
    ReviewPermissions,
    ReviewSource,
    BrowseOriginals,
}

#[derive(Clone, Copy)]
enum OpenSubject {
    File {
        vault: VaultId,
        resource: ResourceId,
        mode: Option<Mode>,
    },
    SharedFile(VaultId, ResourceId),
    Hosting(VaultId, ResourceId),
    Database(ResourceId, Access),
    Folder(VaultId, usize),
    VaultFiles(VaultId, usize, bool),
    ProtectedFolder(VaultId),
    MigratedFolder(MigratedFolderShortcut),
}

impl OpenSubject {
    fn is_vault_unlock(self, vault: VaultId, destination: VaultUnlock) -> bool {
        matches!(self, Self::VaultFiles(current, _, explorer)
            if current == vault && destination.accepts(explorer))
            || matches!(self, Self::ProtectedFolder(current)
                if current == vault && destination.accepts(true))
    }
}

#[derive(Clone, Copy)]
enum VaultUnlock {
    Desktop,
    Explorer,
    Startup,
}

impl VaultUnlock {
    fn accepts(self, explorer: bool) -> bool {
        match self {
            Self::Desktop => !explorer,
            Self::Explorer => explorer,
            Self::Startup => true,
        }
    }

    fn submit(
        self,
        explorer: impl FnOnce() -> Result<OpenReceipt, FolderIntakeError>,
        desktop: impl FnOnce() -> Result<OpenReceipt, &'static str>,
    ) -> Result<(OpenReceipt, bool), &'static str> {
        if !matches!(self, Self::Desktop) {
            match explorer() {
                Ok(receipt) => return Ok((receipt, true)),
                // ADR 0776: an explicit refusal queues no approval. An
                // unconfirmed reply may already have opened a key prompt.
                Err(FolderIntakeError::Denied) if matches!(self, Self::Startup) => {}
                Err(error) => return Err(error.message()),
            }
        }
        desktop().map(|receipt| (receipt, false))
    }
}

#[derive(Clone, Copy)]
struct MigratedFolderShortcut {
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
    presentation: FolderPresentation,
}

impl MigratedFolderShortcut {
    fn launch(self) -> FolderLaunch {
        FolderLaunch {
            vault: self.vault,
            profile: self.profile,
            scope: FolderLaunchScope::Migrated {
                collection: self.collection,
                anchor: self.anchor,
            },
            presentation: self.presentation,
        }
    }
}

#[derive(Clone, Copy)]
enum FolderReconnect {
    Migrated(MigratedFolderShortcut),
    VaultFiles(bool),
}

#[derive(Clone, Copy)]
struct KeyAssociationScope {
    vault: VaultId,
    resume_file: Option<ResourceId>,
    resume_folder: Option<FolderReconnect>,
    assisted: bool,
    replacement: Option<[u8; 16]>,
    local_setup: bool,
}

impl KeyAssociationScope {
    /// Windows lets only an administrator open a security key's USB interface
    /// for the service (ADR 0706), so setup asks for that approval at once.
    fn setup(vault: VaultId) -> Self {
        Self {
            vault,
            resume_file: None,
            resume_folder: None,
            assisted: true,
            replacement: None,
            local_setup: true,
        }
    }
}

struct OpenMonitor {
    receipt: OpenReceipt,
    subject: OpenSubject,
    description: String,
    last_save: Option<VersionId>,
    can_handoff: bool,
    updates: Receiver<OpenUpdate>,
    control: SyncSender<OpenControl>,
    can_cancel: bool,
    can_lock: bool,
    control_pending: Option<OpenControl>,
    canceled: bool,
    locked: bool,
    released: bool,
    releasing: bool,
    was_active: bool,
    active_observed_at: Option<Instant>,
    save_block_reported: bool,
    explorer_opened: bool,
}

#[derive(Clone, Copy)]
enum OpenMonitorSlot {
    Primary,
    Handoff,
}

impl OpenMonitorSlot {
    fn monitor(self) -> &'static std::thread::LocalKey<RefCell<Option<OpenMonitor>>> {
        match self {
            Self::Primary => &OPEN_MONITOR,
            Self::Handoff => &HANDOFF_MONITOR,
        }
    }

    fn controls(self) -> (u16, u16) {
        match self {
            Self::Primary => (OPEN_STATUS_LABEL, CANCEL_BUTTON),
            Self::Handoff => (HANDOFF_STATUS_LABEL, CANCEL_HANDOFF_BUTTON),
        }
    }
}

enum OpenUpdate {
    State(Result<OpenObservation, &'static str>),
    Retrying,
    ReceiptDenied,
    Cancellation(Result<OpenCancellation, &'static str>),
    Lock(Result<(), &'static str>),
}

#[derive(Clone, Copy, PartialEq)]
enum OpenControl {
    Cancel,
    Lock,
}

#[derive(Clone, Copy)]
enum ProfilePicker {
    Select,
    Open(Mode),
    Change(Mode),
    ResumeEdit,
}

struct AppPage {
    request: profiles::Request,
    metadata: bool,
    page: profiles::Page,
    selected: Option<ProfileId>,
}

impl AppPage {
    fn needs_choice(&self) -> bool {
        self.request.after.is_some() || self.page.more || self.page.entries.len() > 1
    }

    fn selection(&self) -> Option<&profiles::Entry> {
        let selected = self.selected?;
        self.page
            .entries
            .iter()
            .find(|entry| entry.profile == selected)
    }
}

#[derive(Clone, Copy)]
struct PendingFolderHandoff {
    vault: VaultId,
    resource: ResourceId,
    kind: FolderHandoff,
}

thread_local! {
    static PROTECTED_RESTORE_TICKET: Cell<Option<(OpenReceipt, RequestId)>> = const { Cell::new(None) };
    static PROTECTED_RELEASE_TICKET: Cell<Option<(protected_release::Target, RequestId)>> = const { Cell::new(None) };
    static PROTECTED_BACKUP_TICKET: Cell<Option<(VaultId, RequestId)>> = const { Cell::new(None) };
    static DASHBOARD_VIEW: RefCell<Option<Vec<HWND>>> = const { RefCell::new(None) };
    static DASHBOARD_POLICY: RefCell<Vec<protected_policy::Row>> = const { RefCell::new(Vec::new()) };
    static DASHBOARD_SESSION: RefCell<dashboard_session::DashboardSession> = Default::default();
    static DASHBOARD_EDIT_TICKET: Cell<Option<(VaultId, RequestId)>> = const { Cell::new(None) };
    static REQUEST: RefCell<Option<Receiver<Result<Completed, &'static str>>>> = const { RefCell::new(None) };
    static MIGRATION_PROGRESS: RefCell<Option<Receiver<import::FolderVerification>>> = const { RefCell::new(None) };
    static LOCK_REQUEST: RefCell<Option<Receiver<Result<(), &'static str>>>> = const { RefCell::new(None) };
    /// Why this window's protected folder session last locked, until the next unlock.
    static KEY_REMOVED: Cell<bool> = const { Cell::new(false) };
    // The service refused dashboard policy because this account has no enrolled key.
    static ENROLLMENT_NEEDED: Cell<bool> = const { Cell::new(false) };
    static SETUP_STATE: RefCell<home::SetupState> = const {
        RefCell::new(home::SetupState { uncreated: Vec::new(), key_unwatched: false })
    };
    /// The dashboard says sessions are closing until the service reports the lock.
    static LOCK_CLOSING: Cell<bool> = const { Cell::new(false) };
    /// A folder whose approved addition continues into its setup.
    static FOLDER_TO_SET_UP: RefCell<Option<String>> = const { RefCell::new(None) };
    /// The service reported no backup location for this vault during this run.
    static BACKUP_UNCONFIGURED: Cell<bool> = const { Cell::new(false) };
    /// Recovery complete opens by itself at most once per desktop run.
    static RECOVERY_SHOWN: Cell<bool> = const { Cell::new(false) };
    static BROWSE: RefCell<Option<(VaultId, bool, resources::Page)>> = const { RefCell::new(None) };
    static PROFILE_PAGE: RefCell<Option<AppPage>> = const { RefCell::new(None) };
    static OPEN_MONITOR: RefCell<Option<OpenMonitor>> = const { RefCell::new(None) };
    static HANDOFF_MONITOR: RefCell<Option<OpenMonitor>> = const { RefCell::new(None) };
    static PENDING_FOLDER_HANDOFF: Cell<Option<PendingFolderHandoff>> = const { Cell::new(None) };
    static EXPORT_RECEIPT: RefCell<Option<(VaultId, export::Receipt)>> = const { RefCell::new(None) };
    static SERVICE_DIALOG: Cell<bool> = const { Cell::new(false) };
    /// Set when the user chose Service status, so success is reported too.
    static KEY_API_UNAVAILABLE: Cell<bool> = const { Cell::new(false) };
    static SERVICE_REPORT: Cell<bool> = const { Cell::new(false) };
    static RETURN_EXPLORER_SCOPE: Cell<bool> = const { Cell::new(false) };
    static SERVICE_PAGE: RefCell<Option<ServicePage>> = const { RefCell::new(None) };
    static LOCKED_PAGE: RefCell<Option<Vec<HWND>>> = const { RefCell::new(None) };
    static OPTIONS_OPEN: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn guided(spanish: bool, restore: bool) -> ExitCode {
    home::begin_guide(spanish, restore);
    run(None)
}

fn menu_key(key: WPARAM, flags: LPARAM, spanish: bool) -> Option<u8> {
    const ALT: LPARAM = 1 << 29;
    const REPEATED: LPARAM = 1 << 30;
    if flags & (ALT | REPEATED) != ALT {
        return None;
    }
    let key = u8::try_from(key).ok()?;
    match (spanish, key) {
        (true, b'A' | b'Y') | (false, b'M' | b'H') => Some(key.to_ascii_lowercase()),
        _ => None,
    }
}

pub(super) fn run(startup: Option<Startup>) -> ExitCode {
    #[cfg(all(debug_assertions, feature = "desktop-demo"))]
    if matches!(startup, Some(Startup::Demo)) {
        demo::prepare();
    }
    if startup.is_none() {
        // Mexasafe may still be running in the notification area.
        // SAFETY: the class name is static, and showing a stale window does nothing.
        unsafe {
            let running = FindWindowW(w!("MexasafeDesktop"), null());
            if !running.is_null() {
                ShowWindow(running, SW_RESTORE);
                SetForegroundWindow(running);
                return ExitCode::SUCCESS;
            }
        }
    }
    // SAFETY: the class descriptor and all string arguments outlive the
    // synchronous registration and window creation calls.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (appearance::BACKGROUND + 1) as _,
            lpszClassName: w!("MexasafeDesktop"),
            ..Default::default()
        };
        if instance.is_null() || RegisterClassW(&class) == 0 {
            return ExitCode::FAILURE;
        }
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class.lpszClassName,
            w!("Mexasafe"),
            WS_OVERLAPPED
                | WS_CAPTION
                | WS_SYSMENU
                | WS_MINIMIZEBOX
                | WS_THICKFRAME
                | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WINDOW_WIDTH,
            VAULT_HEIGHT,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if window.is_null() {
            return ExitCode::FAILURE;
        }
        ShowWindow(window, SW_SHOW);
        SetFocus(GetDlgItem(window, i32::from(CHOOSE_VAULT)));
        match startup {
            #[cfg(test)]
            Some(Startup::HandoffFixture(vault, resource, profile)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                set_resource(window, Some(resource));
                start_request(window, move || {
                    let receipt = submit_application(vault, resource, Mode::Edit, Some(profile))?;
                    Ok(Completed::Open {
                        receipt,
                        subject: OpenSubject::File {
                            vault,
                            resource,
                            mode: Some(Mode::Edit),
                        },
                    })
                });
            }
            #[cfg(all(debug_assertions, feature = "desktop-demo"))]
            Some(Startup::Demo) => demo::initialize(window),
            Some(Startup::ExplorerUnlock) => {
                choose_vault(window, None, VaultChoice::ExplorerUnlock)
            }
            Some(Startup::ExplorerSetup { return_scope }) => {
                RETURN_EXPLORER_SCOPE.set(return_scope);
                choose_vault(window, None, VaultChoice::ExplorerSetup);
            }
            Some(Startup::ExplorerImportedFolders { return_scope }) => {
                RETURN_EXPLORER_SCOPE.set(return_scope);
                choose_vault(window, None, VaultChoice::ImportedFolders);
            }
            Some(Startup::ExplorerAppRequirements(vault, collection)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                prepare_app_review(
                    window,
                    vault,
                    vault_cli::app_review::Scope::Folder(collection),
                    None,
                );
            }
            Some(Startup::ExplorerAppReviewStatus(vault, collection)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                list_folder_app_reviews(window, vault, Some(collection), None);
            }
            Some(Startup::ExplorerAddFiles(vault, anchor)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                open_file_copy_for(
                    window,
                    file_copy::Destination::anchored(vault, anchor),
                    false,
                );
            }
            Some(Startup::ExplorerVersionHistory(vault, resource)) => {
                // File details hold version history; the broker still checks
                // the caller's metadata grant for this file.
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                SendMessageW(
                    GetDlgItem(window, i32::from(METADATA_MODE)),
                    BM_SETCHECK,
                    BST_CHECKED as usize,
                    0,
                );
                change_mode(window);
                set_resource(window, Some(resource));
                browse_profiles(window, false);
            }
            Some(Startup::ExplorerAddToMexasafe(vault, anchor)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                open_file_copy_for(
                    window,
                    file_copy::Destination::anchored(vault, anchor),
                    true,
                );
            }
            Some(Startup::ExplorerAddToFolder(vault, folder)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                open_file_copy_for(
                    window,
                    file_copy::Destination::explorer(vault, folder),
                    true,
                );
            }
            Some(Startup::Folder(folder)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(folder.vault.0)),
                );
                SendMessageW(
                    GetDlgItem(window, i32::from(METADATA_MODE)),
                    BM_SETCHECK,
                    BST_CHECKED as usize,
                    0,
                );
                change_mode(window);
                if folder.presentation == FolderPresentation::MigrationReview {
                    request_migration_review(window, folder);
                } else {
                    request_folder_view(window, folder);
                }
            }
            Some(Startup::File(vault, resource)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                set_resource(window, Some(resource));
                browse_profiles(window, false);
            }
            Some(Startup::VaultFolder(vault)) => {
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                unlock_vault_file_names(window, vault);
            }
            None => {
                show_dashboard(window);
                check_service(window);
            }
        }
        let mut message = MSG::default();
        loop {
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => return ExitCode::FAILURE,
                0 => return ExitCode::SUCCESS,
                _ => {}
            }
            // Route menu shortcuts to the parent even when a child has focus.
            // Leave AltGr, repeats and unrelated system keys to Windows.
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL};
            if message.message == WM_SYSKEYDOWN
                && let Some(key) = menu_key(message.wParam, message.lParam, home::spanish())
                && (message.hwnd == window || IsChild(window, message.hwnd) != 0)
                && !GetMenu(window).is_null()
                && GetKeyState(VK_CONTROL as i32) >= 0
            {
                SendMessageW(window, WM_SYSCOMMAND, SC_KEYMENU as WPARAM, key as LPARAM);
            } else if matches!(message.message, WM_SYSKEYDOWN | WM_SYSKEYUP | WM_SYSCHAR)
                || IsDialogMessageW(window, &message) == 0
            {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires the disposable Windows broker and desktop console runner"]
fn live_workspace_handoff_main_window_fixture() {
    assert_eq!(
        run(Some(Startup::HandoffFixture(
            VaultId([2; 16]),
            ResourceId([5; 16]),
            ProfileId([17; 16]),
        ))),
        ExitCode::SUCCESS
    );
}

pub(super) fn invalid_launch(message: &str) -> ExitCode {
    let text: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: The dialog reads terminated message text for the duration of the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            w!("Mexasafe"),
            MB_OK | MB_ICONERROR,
        );
    }
    ExitCode::FAILURE
}

/// Text for the About dialog. WinFsp's FLOSS exception requires its notice in
/// the user interface.
fn about_text() -> String {
    format!(
        "Mexasafe {}\n\
         Copyright (c) 2026 Mexasafe contributors.\n\
         Licensed under the MIT License or the Apache License 2.0, at your option.\n\
         \n\
         WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos\n\
         https://github.com/winfsp/winfsp\n\
         \n\
         Dokany, licensed under the GNU LGPL version 3\n\
         https://github.com/dokan-dev/dokany\n\
         \n\
         See THIRD_PARTY_NOTICES.md for all third-party licenses.",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
#[test]
fn about_text_carries_the_required_winfsp_notice() {
    let text = about_text();
    assert!(text.contains("WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos"));
    assert!(text.contains("https://github.com/winfsp/winfsp"));
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    // The message box shows every character, so no line may start indented.
    assert!(text.lines().all(|line| !line.starts_with(' ')));
}

fn show_about(window: HWND) {
    let text: Vec<_> = about_text().encode_utf16().chain([0]).collect();
    // SAFETY: The dialog reads terminated message text for the duration of the call.
    unsafe {
        MessageBoxW(
            window,
            text.as_ptr(),
            localized_wide!("About Mexasafe", "Acerca de Mexasafe"),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_CREATE => {
            // SAFETY: WM_CREATE identifies the live window and a valid
            // CREATESTRUCTW for this synchronous call.
            let instance = unsafe { (*(lparam as *const CREATESTRUCTW)).hInstance };
            appearance::initialize();
            if !build_controls(window, instance) || !attach_menu(window) {
                return -1;
            }
            0
        }
        WM_COMMAND => {
            #[cfg(all(debug_assertions, feature = "desktop-demo"))]
            if demo::active() {
                demo::command(window, wparam as u16, (wparam >> 16) as u16);
                return 0;
            }
            match (wparam as u16, (wparam >> 16) as u16) {
                (SERVICE_RETRY, 0) => check_service(window),
                (SERVICE_COPY, 0) => copy_service_diagnostic(window),
                (MANAGE_VAULT, 0) => open_vault_management(window),
                (LOCKED_FOLDER_SETUP, 0) => {
                    if read_id(window, VAULT_FIELD).is_some() {
                        open_vault_management(window);
                    } else {
                        choose_vault(window, None, VaultChoice::ManageFolders);
                    }
                }
                (CREATE_MEXASAFE_FOLDER, 0) => create_mexasafe_folder(window),
                (SET_UP_MEXASAFE_FOLDER, 0) => open_collection_setup(window, SetupKind::FirstFile),
                (OPEN_EXPLORER, 0) => open_mexasafe_explorer(window, None),
                (OPEN_IMPORTED_FOLDERS, 0) => {
                    if read_id(window, VAULT_FIELD).is_some() {
                        open_collection_setup(window, SetupKind::ImportedFolders);
                    } else {
                        choose_vault(window, None, VaultChoice::ImportedFolders);
                    }
                }
                (ADD_APPROVED_APP, 0) => {
                    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                        list_app_review_folders(window, vault, None);
                    }
                }
                (APP_REVIEW_STATUS, 0) => {
                    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                        list_folder_app_reviews(window, vault, None, None);
                    }
                }
                (MANAGED_AUDIT, 0) => open_managed_audit(window),
                (DOMAIN_REVIEW, 0) => open_domain_review(window),
                (MANAGED_REVIEW_MENU, 0) => managed_review::open(window),
                (SQL_SERVER_MENU, 0) => sql_server::open(window),
                (ADVANCED_VAULT_OPTIONS, 0) => {
                    if dashboard_visible() {
                        toggle_dashboard(window);
                    }
                    if !dashboard_visible() {
                        // The locked page would hide the More options page the fields belong to.
                        close_locked_page(window);
                        toggle_vault_options(window);
                    }
                }
                (CHOOSE_VAULT, 0) => choose_vault(window, None, VaultChoice::Browse),
                (LOCKED_UNLOCK, 0) => {
                    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                        close_locked_page(window);
                        unlock_scope(window, vault, VaultUnlock::Startup);
                    } else {
                        choose_vault(window, None, VaultChoice::Unlock);
                    }
                }
                (DASHBOARD_RECOVERY, 0) if dashboard_unlocked(window) => {
                    status(window, "Lock the vault first, then open Recovery options.");
                }
                (LOCKED_RECOVERY | DASHBOARD_RECOVERY | SERVICE_RECOVERY, 0) => {
                    match recovery::choose(window) {
                        Ok(Some(recovery::Choice::LostKey { replace })) => {
                            if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                                prepare_recovery(window, vault, replace);
                            } else {
                                choose_vault(window, None, VaultChoice::Recover { replace });
                            }
                        }
                        Ok(Some(recovery::Choice::SetUp(files))) => set_up_recovery(window, files),
                        Ok(None) => {}
                        Err(reason) => status(window, reason),
                    }
                }
                (UNLOCK_NAMES, 0) => {
                    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                        unlock_scope(window, vault, VaultUnlock::Startup);
                    }
                }
                (VIEW_BUTTON, 0) => open_selected_resource(window, Mode::View),
                (EDIT_BUTTON, 0) => open_selected_resource(window, Mode::Edit),
                (RESUME_EDIT_MENU, 0) => resume_editing(window),
                (FOLDER_BUTTON, 0) => submit_folder_view(window),
                (MIGRATION_MENU, 0) => open_collection_setup(window, SetupKind::FolderMigration),
                (SHARING_MENU, 0) => open_sharing(window, false),
                (SHARING_RECIPIENTS_MENU, 0) => open_sharing(window, true),
                (HOST_FILE_MENU, 0) => open_file_hosting(window),
                (OPEN_SHARED_MENU, 0) => open_shared_file(window),
                (BROWSE_SHARED_MENU, 0) => open_shared_vault(window),
                (SERVICE_STATUS_MENU, 0) => {
                    // Only a check this click starts reports its result.
                    SERVICE_REPORT
                        .set(REQUEST.with_borrow(Option::is_none) && !SERVICE_DIALOG.get());
                    check_service(window);
                }
                (SECURITY_KEYS_MENU, 0) => open_security_keys(window),
                (DATABASE_MENU, 0) => open_database(window),
                (FILE_IMPORT_MENU, 0) => open_collection_setup(window, SetupKind::FirstFile),
                (ADD_FILES_MENU | IMPORT_FILES, 0) => open_file_copy(window),
                (COPY_STATUS_MENU, 0) => open_copy_status(window),
                (RESTORE_STATUS_MENU, 0) => open_file_status(window, file_actions::Kind::Restore),
                (DELETE_FILE_MENU, 0) => open_delete_file(window),
                (RESTORE_DELETED_MENU, 0) => open_restore_deleted(window),
                (PROTECTED_RESTORE, 0) => open_protected_restore(window),
                (id @ HOME..=SETTINGS, 0) => home::navigate(window, id),
                (LANGUAGE | THEME | IDLE | BUSINESS | SPIKE, 0) => {
                    home::preference(window, wparam as u16)
                }
                (KEYS, 0) => open_security_keys(window),
                (SETUP, 0) => home::run_step(window),
                (DASHBOARD_UNLOCK, 0) => unlock_dashboard_folder(window, None),
                (DASHBOARD_LOCK, 0) => start_lock(window),
                (DASHBOARD_BACKUP, 0) => open_vault_backup(window),
                (DASHBOARD_STOP, 0) => stop_protecting_folder(window),
                (DASHBOARD_MORE, 0) => toggle_dashboard(window),
                (DASHBOARD_EDIT_FOLDERS, 0) => edit_dashboard_policy(window, false),
                (DASHBOARD_EDIT_PROGRAMS, 0) => edit_dashboard_policy(window, true),
                (DELETE_STATUS_MENU, 0) => open_file_status(window, file_actions::Kind::Delete),
                (BROWSE_BUTTON, 0) => browse(window, false),
                (NEXT_BUTTON, 0) => browse(window, true),
                // A protected folder locks with the vault, the same as Lock now.
                (CANCEL_BUTTON, 0)
                    if OPEN_MONITOR.with_borrow(|monitor| {
                        monitor.as_ref().is_some_and(|monitor| {
                            matches!(monitor.subject, OpenSubject::ProtectedFolder(..))
                                && monitor.can_lock
                        })
                    }) =>
                {
                    start_lock(window)
                }
                (CANCEL_BUTTON, 0) => control_open(window, OpenMonitorSlot::Primary),
                (SESSION_DETAILS, 0) => show_current_session(window),
                (CANCEL_HANDOFF_BUTTON, 0) => control_open(window, OpenMonitorSlot::Handoff),
                (LOCK_BUTTON, 0) => start_lock(window),
                (VAULT_ACTIVITY_BUTTON, 0) => open_vault_activity(window),
                (VAULT_BACKUP_MENU, 0) => open_vault_backup(window),
                (UPDATE_DETAILS_MENU, 0) => open_update_details(window),
                (ABOUT_MENU, 0) => show_about(window),
                (FILE_SHORTCUT_MENU, 0) => create_file_shortcut(window),
                (WORKSPACE_HANDOFF_MENU, 0) => open_workspace_handoff(window),
                (EXPORT_BUTTON, 0) => submit_export(window),
                (EXPORT_DESTINATION_BUTTON, 0) => choose_export_destination(window),
                (EXPORT_STATUS_BUTTON, 0) => refresh_export(window),
                (PROFILES_BUTTON, 0) => browse_profiles(window, false),
                (APP_REQUIREMENTS_BUTTON, 0) => show_app_requirements(window),
                (NEXT_PROFILES_BUTTON, 0) => browse_profiles(window, true),
                (METADATA_MODE, 0) => change_mode(window),
                (PROFILE_PICKER, 0) => choose_profile(window, ProfilePicker::Select),
                (RESOURCE_LIST, code) if code == LBN_SELCHANGE as u16 => select_resource(window),
                (METADATA_LIST, code) if code == LBN_SELCHANGE as u16 => select_metadata(window),
                (VAULT_FIELD, code) if code == EN_CHANGE as u16 => {
                    home::selection_changed(window);
                    set_label(
                        window,
                        VAULT_SUBTITLE,
                        home::tr(
                            "Single files, imports and other vaults.",
                            "Archivos, importaciones y otras bóvedas.",
                        ),
                    );
                    reset_browse(window);
                    change_resource(window);
                }
                (RESOURCE_FIELD, code) if code == EN_CHANGE as u16 => change_resource(window),
                _ => (),
            }
            0
        }
        WM_TIMER if wparam == POLL_TIMER => {
            poll(window);
            0
        }
        WM_TIMER if wparam == OPEN_TIMER => {
            poll_open(window, OpenMonitorSlot::Primary);
            poll_open(window, OpenMonitorSlot::Handoff);
            0
        }
        WM_TIMER if wparam == LOCK_TIMER => {
            poll_lock(window);
            0
        }
        WM_TIMER if wparam == RESTORE_TIMER => {
            if PROTECTED_RESTORE_TICKET.get().is_none() {
                // SAFETY: this window owns the status timer.
                unsafe { KillTimer(window, RESTORE_TIMER) };
            } else if REQUEST.with_borrow(Option::is_none) {
                open_protected_restore(window);
            }
            0
        }
        WM_TIMER if wparam == BACKUP_TIMER => {
            // Poll the original request even after a switch. Resolving the
            // currently selected vault here could open an unrelated dialog.
            if REQUEST.with_borrow(Option::is_none) {
                // A pending reply re-arms the timer. Errors leave it stopped.
                unsafe { KillTimer(window, BACKUP_TIMER) };
                if let Some((vault, ticket)) = PROTECTED_BACKUP_TICKET.get() {
                    start_vault_backup(window, vault, Some(ticket));
                }
            }
            0
        }
        WM_TIMER if wparam == DASHBOARD_SESSION_TIMER => {
            poll_dashboard_session(window);
            home::tick(window);
            0
        }
        WM_TIMER if wparam == FOLDER_HANDOFF_TIMER => {
            poll_folder_handoff(window);
            0
        }
        WM_TIMER if wparam == appearance::REVOCATION_TIMER => {
            appearance::update_revocation(window, None);
            0
        }
        #[cfg(all(debug_assertions, feature = "desktop-demo"))]
        WM_TIMER if wparam == demo::REVOCATION_DEMO_TIMER => {
            demo::finish_lock(window);
            0
        }
        home::TRAY => {
            home::tray_action(window, lparam as u32);
            0
        }
        WM_GETMINMAXINFO => {
            // SAFETY: Windows supplies the writable tracking limits.
            unsafe {
                let info = &mut *(lparam as *mut MINMAXINFO);
                info.ptMinTrackSize.x = WINDOW_WIDTH;
                info.ptMinTrackSize.y = if SERVICE_PAGE.with_borrow(Option::is_some) {
                    SERVICE_HEIGHT
                } else {
                    vault_window_height()
                };
            }
            0
        }
        WM_SIZE if dashboard_visible() && wparam != SIZE_MINIMIZED as usize => {
            home::resize(window);
            0
        }
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE | WM_THEMECHANGED => {
            appearance::refresh_system_colors(window);
            // SAFETY: retain the default processing for the original system message.
            unsafe { DefWindowProcW(window, message, wparam, lparam) }
        }
        WM_ERASEBKGND if home::dark() => home::background(window, wparam),
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT if home::dark() => home::color(wparam),
        WM_CLOSE if home::keep_running(window) => 0,
        WM_DESTROY => {
            home::remove_tray(window);
            if let Some(page) = SERVICE_PAGE.with(|page| page.take()) {
                // SAFETY: The menu was detached from this window when the page opened.
                unsafe { DestroyMenu(page.menu) };
            }
            OPEN_MONITOR.with(|monitor| monitor.take());
            HANDOFF_MONITOR.with(|monitor| monitor.take());
            PENDING_FOLDER_HANDOFF.set(None);
            // SAFETY: PostQuitMessage applies to this window's UI thread.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_NCDESTROY => {
            appearance::release();
            // SAFETY: Default processing completes destruction of this window.
            unsafe { DefWindowProcW(window, message, wparam, lparam) }
        }
        WM_PAINT if SERVICE_PAGE.with_borrow(Option::is_some) => appearance::paint_service(window),
        WM_PAINT if LOCKED_PAGE.with_borrow(Option::is_some) => appearance::paint_locked(window),
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => appearance::control_color(wparam),
        WM_DRAWITEM if wparam == usize::from(RESOURCE_LIST) => {
            appearance::draw_file_row(lparam, true, 0)
        }
        WM_DRAWITEM if wparam == appearance::REVOCATION_NOTICE as usize => {
            appearance::draw_revocation(lparam)
        }
        WM_DRAWITEM => appearance::draw_button(lparam),
        // SAFETY: unhandled messages retain the supplied window parameters.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

fn attach_menu(window: HWND) -> bool {
    #[cfg(all(debug_assertions, feature = "desktop-demo"))]
    if demo::active() {
        return true;
    }
    // SAFETY: A new menu becomes owned by the live window after attachment.
    // On failure the unattached menu is destroyed here.
    unsafe {
        let menu = CreateMenu();
        if menu.is_null() {
            return false;
        }
        let files = CreatePopupMenu();
        if files.is_null() {
            DestroyMenu(menu);
            return false;
        }
        let more = CreatePopupMenu();
        let sharing = CreatePopupMenu();
        let single = CreatePopupMenu();
        if more.is_null() || sharing.is_null() || single.is_null() {
            DestroyMenu(single);
            DestroyMenu(sharing);
            DestroyMenu(more);
            DestroyMenu(files);
            DestroyMenu(menu);
            return false;
        }
        // ADR 0801: the first-release items stay on top; the rest, including
        // parked areas, move to the More submenu with their handlers intact.
        let appended = release_menu()
            .iter()
            .all(|&(id, label)| AppendMenuW(files, MF_STRING, usize::from(id), label) != 0)
            && more_menu()
                .iter()
                .all(|&(id, label)| AppendMenuW(more, MF_STRING, usize::from(id), label) != 0)
            && single_file_menu().iter().all(|&(id, label)| {
                let flags = if id == 0 { MF_SEPARATOR } else { MF_STRING };
                AppendMenuW(single, flags, usize::from(id), label) != 0
            })
            && AppendMenuW(more, MF_SEPARATOR, 0, null()) != 0
            && sharing_database_menu()
                .iter()
                .filter(|(id, _)| home::business_action(*id))
                .all(|&(id, label)| AppendMenuW(sharing, MF_STRING, usize::from(id), label) != 0)
            && AppendMenuW(
                more,
                MF_POPUP,
                sharing as usize,
                if home::spanish() {
                    w!("Herramientas de &empresa")
                } else {
                    w!("&Business tools")
                },
            ) != 0
            && AppendMenuW(
                more,
                MF_POPUP,
                single as usize,
                if home::spanish() {
                    w!("Archivos &individuales (anterior)")
                } else {
                    w!("S&ingle files (older)")
                },
            ) != 0
            && AppendMenuW(
                single,
                MF_STRING | MF_GRAYED,
                usize::from(WORKSPACE_HANDOFF_MENU),
                localized_wide!(
                    "&Open active file in another program…",
                    "Abrir archivo activo en &otro programa…"
                ),
            ) != 0;
        if !appended
            || AppendMenuW(files, MF_SEPARATOR, 0, null()) == 0
            || AppendMenuW(
                files,
                MF_POPUP,
                more as usize,
                if home::spanish() {
                    w!("&Más")
                } else {
                    w!("&More")
                },
            ) == 0
        {
            DestroyMenu(more);
            DestroyMenu(files);
            DestroyMenu(menu);
            return false;
        }
        if AppendMenuW(
            menu,
            MF_POPUP,
            files as usize,
            if home::spanish() {
                w!("&Administrar bóveda")
            } else {
                w!("&Manage vault")
            },
        ) == 0
        {
            DestroyMenu(files);
            DestroyMenu(menu);
            return false;
        }
        let help = CreatePopupMenu();
        if help.is_null()
            || AppendMenuW(
                help,
                MF_STRING,
                usize::from(ABOUT_MENU),
                if home::spanish() {
                    w!("&Acerca de Mexasafe…")
                } else {
                    w!("&About Mexasafe…")
                },
            ) == 0
            || AppendMenuW(
                menu,
                MF_POPUP,
                help as usize,
                if home::spanish() {
                    w!("A&yuda")
                } else {
                    w!("&Help")
                },
            ) == 0
        {
            if !help.is_null() {
                DestroyMenu(help);
            }
            DestroyMenu(menu);
            return false;
        }
        if GetMenuItemCount(sharing) == 0 {
            // Locate the exact popup even when commands are reordered.
            let removed = (0..GetMenuItemCount(more)).any(|index| {
                GetSubMenu(more, index) == sharing
                    && DeleteMenu(more, index as u32, MF_BYPOSITION) != 0
            });
            if !removed {
                DestroyMenu(menu);
                return false;
            }
        }
        if SetMenu(window, menu) == 0 {
            DestroyMenu(menu);
            return false;
        }
    }
    true
}

fn build_controls(window: HWND, instance: HINSTANCE) -> bool {
    // Long paths wrap; the scroll bar appears only when the list overflows.
    let read_only = WS_TABSTOP | WS_BORDER | (ES_READONLY | ES_MULTILINE) as u32;
    let controls = [
        (
            w!("STATIC"),
            w!("Vault locked"),
            SS_NOPREFIX,
            DASHBOARD_LOCK_STATE,
            [28, 15, 411, 42],
        ),
        (
            w!("BUTTON"),
            w!("Unlock"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            DASHBOARD_UNLOCK,
            [448, 20, 126, 36],
        ),
        (
            w!("BUTTON"),
            w!("Lock now"),
            WS_TABSTOP,
            DASHBOARD_LOCK,
            [582, 20, 102, 36],
        ),
        (w!("BUTTON"), w!(""), WS_TABSTOP, HOME, [28, 74, 116, 34]),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            FOLDERS,
            [151, 74, 121, 34],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            RECOVERY,
            [279, 74, 133, 34],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            BACKUPS,
            [419, 74, 126, 34],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            SETTINGS,
            [552, 74, 132, 34],
        ),
        (
            w!("STATIC"),
            w!("Protected folders"),
            SS_NOPREFIX,
            DASHBOARD_FOLDERS_LABEL,
            [28, 133, 435, 28],
        ),
        (
            w!("BUTTON"),
            w!("Manage folders…"),
            WS_TABSTOP,
            DASHBOARD_EDIT_FOLDERS,
            [488, 125, 196, 32],
        ),
        (
            w!("EDIT"),
            w!(""),
            read_only,
            DASHBOARD_FOLDERS,
            [28, 166, 656, 84],
        ),
        (
            w!("STATIC"),
            w!("Allowed programs"),
            SS_NOPREFIX,
            DASHBOARD_PROGRAMS_LABEL,
            [28, 271, 435, 28],
        ),
        (
            w!("BUTTON"),
            w!("Manage programs…"),
            WS_TABSTOP,
            DASHBOARD_EDIT_PROGRAMS,
            [488, 263, 196, 32],
        ),
        (
            w!("EDIT"),
            w!(""),
            read_only,
            DASHBOARD_PROGRAMS,
            [28, 304, 656, 86],
        ),
        (
            w!("BUTTON"),
            w!("Stop protecting a folder…"),
            WS_TABSTOP | WS_DISABLED,
            DASHBOARD_STOP,
            [28, 400, 252, 32],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            HEALTH,
            [28, 267, 650, 100],
        ),
        (w!("STATIC"), w!(""), SS_NOPREFIX, HELP, [28, 140, 650, 109]),
        (
            w!("BUTTON"),
            w!("Restore an earlier version…"),
            WS_TABSTOP,
            PROTECTED_RESTORE,
            [28, 382, 210, 36],
        ),
        (
            w!("BUTTON"),
            w!("Back up vault…"),
            WS_TABSTOP,
            DASHBOARD_BACKUP,
            [250, 382, 206, 36],
        ),
        (
            w!("BUTTON"),
            w!("Recovery options…"),
            WS_TABSTOP,
            DASHBOARD_RECOVERY,
            [250, 382, 206, 36],
        ),
        (
            w!("BUTTON"),
            w!("More…"),
            WS_TABSTOP,
            DASHBOARD_MORE,
            [460, 382, 218, 36],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            LANGUAGE,
            [28, 255, 206, 34],
        ),
        (w!("BUTTON"), w!(""), WS_TABSTOP, THEME, [244, 255, 206, 34]),
        (w!("BUTTON"), w!(""), WS_TABSTOP, IDLE, [460, 255, 218, 34]),
        (w!("BUTTON"), w!(""), WS_TABSTOP, KEYS, [28, 308, 206, 34]),
        (w!("BUTTON"), w!(""), WS_TABSTOP, SPIKE, [460, 308, 218, 34]),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            BUSINESS,
            [244, 308, 206, 34],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            SETUP,
            [28, 382, 206, 36],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            DASHBOARD_STATUS,
            [28, 440, 656, 68],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            VAULT_HEADING,
            [28, 12, 300, 40],
        ),
        (
            w!("STATIC"),
            localized_wide!(
                "Single files, imports and other vaults.",
                "Archivos, importaciones y otras bóvedas."
            ),
            SS_NOPREFIX,
            VAULT_SUBTITLE,
            [28, 55, 345, 22],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            IMPORT_FILES,
            [430, 25, 121, 33],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            CHOOSE_VAULT,
            [28, 87, 126, 31],
        ),
        (
            w!("BUTTON"),
            // ADR 0766 stage 2: the unlock also covers approved apps for these files.
            w!(""),
            WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
            UNLOCK_NAMES,
            [163, 87, 130, 31],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            OPEN_EXPLORER,
            [301, 87, 174, 31],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            VAULT_ID_LABEL,
            [28, 516, 98, 23],
        ),
        (
            w!("EDIT"),
            w!(""),
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            VAULT_FIELD,
            [128, 512, 205, 27],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            RESOURCE_ID_LABEL,
            [348, 516, 98, 23],
        ),
        (
            w!("EDIT"),
            w!(""),
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            RESOURCE_FIELD,
            [448, 512, 230, 27],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            METADATA_MODE,
            [28, 544, 134, 25],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            BROWSE_BUTTON,
            [166, 87, 157, 31],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | WS_DISABLED,
            NEXT_BUTTON,
            [562, 401, 116, 29],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            ACCESS_COLUMN,
            [523, 132, 155, 23],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            FILE_COLUMN,
            [71, 132, 390, 23],
        ),
        (
            w!("LISTBOX"),
            w!(""),
            WS_BORDER
                | WS_TABSTOP
                | WS_VSCROLL
                | (LBS_NOTIFY | LBS_HASSTRINGS | LBS_OWNERDRAWFIXED | LBS_NOINTEGRALHEIGHT) as u32,
            RESOURCE_LIST,
            [28, 156, 650, 191],
        ),
        (
            w!("LISTBOX"),
            w!(""),
            WS_BORDER | WS_TABSTOP | WS_VSCROLL | (LBS_NOTIFY | LBS_EXTENDEDSEL) as u32,
            METADATA_LIST,
            [28, 156, 650, 191],
        ),
        (
            w!("BUTTON"),
            w!("Choose app…"),
            WS_TABSTOP | WS_DISABLED,
            PROFILE_PICKER,
            [275, 358, 125, 36],
        ),
        (
            w!("BUTTON"),
            w!("Open"),
            WS_TABSTOP | WS_DISABLED | BS_DEFPUSHBUTTON as u32,
            VIEW_BUTTON,
            [410, 358, 106, 36],
        ),
        (
            w!("BUTTON"),
            w!("Open for editing"),
            WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
            EDIT_BUTTON,
            [526, 358, 152, 36],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | WS_DISABLED,
            FOLDER_BUTTON,
            [501, 358, 177, 36],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            APP_AVAILABILITY_LABEL,
            [28, 358, 239, 39],
        ),
        (
            w!("STATIC"),
            localized_wide!("Select a file.", "Selecciona un archivo."),
            0,
            STATUS_LABEL,
            [28, 404, 500, 38],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            SESSION_DETAILS,
            [544, 405, 134, 30],
        ),
        (
            w!("STATIC"),
            w!(""),
            0,
            OPEN_STATUS_LABEL,
            [28, 441, 500, 41],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Cancel open", "Cancelar apertura"),
            WS_TABSTOP | WS_DISABLED,
            CANCEL_BUTTON,
            [544, 443, 134, 30],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            LOCK_BUTTON,
            [562, 25, 116, 33],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            LOCK_STATUS_LABEL,
            [378, 55, 300, 29],
        ),
        (
            w!("STATIC"),
            w!(""),
            0,
            VERSION_ID_LABEL,
            [28, 568, 160, 21],
        ),
        (
            w!("EDIT"),
            w!(""),
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            VERSION_FIELD,
            [28, 590, 288, 26],
        ),
        (
            w!("STATIC"),
            w!(""),
            0,
            DESTINATION_LABEL,
            [337, 568, 240, 21],
        ),
        (
            w!("EDIT"),
            w!(""),
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            DESTINATION_FIELD,
            [337, 590, 246, 26],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            EXPORT_DESTINATION_BUTTON,
            [591, 590, 87, 26],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            VAULT_ACTIVITY_BUTTON,
            [334, 87, 104, 31],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            EXPORT_BUTTON,
            [362, 623, 148, 29],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | WS_DISABLED,
            EXPORT_STATUS_BUTTON,
            [521, 623, 157, 29],
        ),
        (
            w!("STATIC"),
            w!(""),
            0,
            EXPORT_STATUS_LABEL,
            [28, 623, 323, 33],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            HANDOFF_STATUS_LABEL,
            [28, 482, 500, 31],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Cancel switch", "Cancelar cambio"),
            WS_TABSTOP | WS_DISABLED,
            CANCEL_HANDOFF_BUTTON,
            [544, 480, 134, 29],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            EXPORT_HEADING,
            [337, 543, 330, 23],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            MANAGE_VAULT,
            [483, 87, 195, 31],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            SERVICE_HEADING,
            [28, 25, 650, 53],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            SERVICE_LOCKED,
            [105, 106, 550, 34],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            SERVICE_GUIDANCE,
            [105, 145, 550, 62],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_NOPREFIX,
            SERVICE_DIAGNOSTIC,
            [28, 211, 650, 46],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            SERVICE_RETRY,
            [28, 264, 163, 38],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            SERVICE_COPY,
            [205, 264, 179, 38],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            SERVICE_RECOVERY,
            [398, 264, 179, 38],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_CENTER,
            LOCKED_HEADING,
            [78, 170, 550, 47],
        ),
        (
            w!("STATIC"),
            w!(""),
            SS_CENTER,
            LOCKED_GUIDANCE,
            [78, 226, 550, 36],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            LOCKED_UNLOCK,
            [253, 282, 200, 42],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            LOCKED_RECOVERY,
            [113, 338, 230, 34],
        ),
        (
            w!("BUTTON"),
            w!(""),
            WS_TABSTOP,
            LOCKED_FOLDER_SETUP,
            [363, 338, 230, 34],
        ),
    ];
    // SAFETY: class names and captions are terminated static strings.
    // Child IDs are integer handles in the documented CreateWindowEx form.
    unsafe {
        for (class, caption, style, id, [x, y, width, height]) in controls {
            if DASHBOARD_CONTROLS.contains(&id) || matches!(id, DASHBOARD_STATUS | DASHBOARD_MORE) {
                home::remember(id, [x, y, width, height]);
            }
            let visibility = if id == CANCEL_HANDOFF_BUTTON
                || matches!(id, NEXT_BUTTON | CANCEL_BUTTON | SESSION_DETAILS)
                || (matches!(id, BROWSE_BUTTON | VAULT_ACTIVITY_BUTTON) && !demo_active())
                || (id == UNLOCK_NAMES && demo_active())
                || VAULT_OPTION_CONTROLS.contains(&id)
                || SERVICE_CONTROLS.contains(&id)
                || LOCKED_CONTROLS.contains(&id)
                || DASHBOARD_CONTROLS.contains(&id)
                || matches!(id, DASHBOARD_STATUS | DASHBOARD_MORE)
            {
                0
            } else {
                WS_VISIBLE
            };
            let child = CreateWindowExW(
                0,
                class,
                caption,
                WS_CHILD | WS_CLIPSIBLINGS | visibility | style,
                x,
                y,
                width,
                height,
                window,
                usize::from(id) as _,
                instance,
                null(),
            );
            if child.is_null() {
                return false;
            }
            let font = appearance::font(
                matches!(
                    id,
                    SERVICE_HEADING | VAULT_HEADING | LOCKED_HEADING | DASHBOARD_LOCK_STATE
                ),
                matches!(
                    id,
                    SERVICE_LOCKED
                        | EXPORT_HEADING
                        | DASHBOARD_FOLDERS_LABEL
                        | DASHBOARD_PROGRAMS_LABEL
                ),
            );
            SendMessageW(child, WM_SETFONT, font as WPARAM, 1);
            if id == RESOURCE_LIST {
                SendMessageW(child, LB_SETITEMHEIGHT, 0, 38);
            } else if matches!(id, VAULT_FIELD | RESOURCE_FIELD | VERSION_FIELD) {
                SendMessageW(child, EM_SETLIMITTEXT, 33, 0);
            } else if id == DESTINATION_FIELD {
                SendMessageW(child, EM_SETLIMITTEXT, MAX_DESTINATION_BYTES + 1, 0);
            }
        }
    }
    home::refresh_fixed_labels(window);
    refresh_profile_controls(window);
    true
}

fn demo_active() -> bool {
    #[cfg(all(debug_assertions, feature = "desktop-demo"))]
    return demo::active();
    #[cfg(not(all(debug_assertions, feature = "desktop-demo")))]
    false
}

fn read_id(window: HWND, control: u16) -> Option<[u8; 16]> {
    let mut buffer = [0u16; 34];
    // SAFETY: the input buffer holds the maximum requested UTF-16 units.
    let length = unsafe { GetDlgItemTextW(window, i32::from(control), buffer.as_mut_ptr(), 34) };
    if length != 32 {
        return None;
    }
    let text = String::from_utf16(&buffer[..32]).ok()?;
    identifier(OsStr::new(&text)).filter(|value| *value != [0; 16])
}

fn open_selected_resource(window: HWND, mode: Mode) {
    let Some(scope) = resource_scope(window) else {
        return;
    };
    let selected_can_open = selected_profile(window, scope)
        .is_some_and(|entry| mode == Mode::View || entry.edit_granted);
    if selected_can_open {
        submit(window, mode, false);
    } else if !metadata_mode(window) {
        choose_profile(window, ProfilePicker::Open(mode));
    }
}

fn resume_editing(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some(scope) = resource_scope(window) else {
        ask_for_file(window, "Resume editing");
        return;
    };
    if metadata_mode(window) {
        status(window, "Choose a protected editing app for this file.");
        return;
    }
    if selected_profile(window, scope).is_some_and(|entry| entry.checkpoint_resume) {
        choose_edit_source(window);
    } else {
        request_profile_page(
            window,
            profiles::Request {
                vault: scope.0,
                resource: scope.1,
                after: None,
            },
            false,
            Some(ProfilePicker::ResumeEdit),
        );
    }
}

fn resume_after_association(window: HWND, vault: VaultId, resource: ResourceId) {
    if metadata_mode(window) {
        // SAFETY: the metadata checkbox belongs to this window.
        unsafe {
            SendMessageW(
                GetDlgItem(window, i32::from(METADATA_MODE)),
                BM_SETCHECK,
                0,
                0,
            );
        }
        change_mode(window);
    }
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
        set_label(
            window,
            VAULT_FIELD,
            &format!("{:032x}", u128::from_be_bytes(vault.0)),
        );
    }
    if read_id(window, RESOURCE_FIELD).map(ResourceId) != Some(resource) {
        let row = BROWSE.with(|browse| {
            let browse = browse.borrow();
            let (page_vault, _, page) = browse.as_ref()?;
            if *page_vault != vault {
                return None;
            }
            page.entries
                .iter()
                .position(|entry| entry.resource == resource)
        });
        // SAFETY: the resource list belongs to the live window. -1 clears an
        // unrelated selection when the interrupted file is on another page.
        unsafe {
            SendMessageW(
                GetDlgItem(window, i32::from(RESOURCE_LIST)),
                LB_SETCURSEL,
                row.unwrap_or(usize::MAX),
                0,
            );
        }
        set_resource(window, Some(resource));
    }
    resume_editing(window);
}

fn choose_edit_source(window: HWND) {
    let Some(scope) = resource_scope(window) else {
        return;
    };
    let Some(selected) = selected_profile(window, scope).filter(|entry| entry.edit_granted) else {
        return;
    };
    match dialogs::choose_edit_source(window, &selected, None) {
        Ok(Some(source))
            if resource_scope(window) == Some(scope)
                && selected_profile(window, scope).as_ref() == Some(&selected)
                && !metadata_mode(window) =>
        {
            submit(
                window,
                Mode::Edit,
                matches!(source, dialogs::EditSource::Checkpoint),
            );
        }
        Ok(_) => {}
        Err(reason) => status(window, reason),
    }
}

fn submit(window: HWND, mode: Mode, resume_checkpoint: bool) {
    let Some(vault) = read_id(window, VAULT_FIELD) else {
        status(
            window,
            "Enter the vault ID: 32 characters, digits 0–9 and letters a–f.",
        );
        return;
    };
    let Some(resource) = read_id(window, RESOURCE_FIELD) else {
        status(
            window,
            "Enter the resource ID: 32 characters, digits 0–9 and letters a–f.",
        );
        return;
    };
    let vault = VaultId(vault);
    let resource = ResourceId(resource);
    let Some(entry) = selected_profile(window, (vault, resource)) else {
        status(window, "Choose an approved program for the selected file.");
        return;
    };
    let metadata = metadata_mode(window);
    if mode == Mode::Edit && (metadata || !entry.edit_granted) {
        status(window, "The selected application is available for viewing.");
        return;
    }
    if resume_checkpoint && !entry.checkpoint_resume {
        status(
            window,
            "Choose an approved editing app that supports checkpoints.",
        );
        return;
    }
    let profile = entry.profile;
    start_request(window, move || {
        let receipt = if metadata {
            submit_metadata(vault, resource, profile)
        } else if resume_checkpoint {
            resume_edit_checkpoint(vault, resource, profile)
        } else {
            submit_application(vault, resource, mode, Some(profile))
        }?;
        Ok(Completed::Open {
            receipt,
            subject: OpenSubject::File {
                vault,
                resource,
                mode: (!metadata).then_some(mode),
            },
        })
    });
}

fn submit_folder_view(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    let mut resources = selected_metadata_resources(window);
    if resources.is_empty() {
        return;
    }
    resources.sort_unstable();
    request_folder_view(
        window,
        FolderLaunch {
            vault,
            profile: None,
            scope: FolderLaunchScope::Resources(resources),
            presentation: FolderPresentation::Desktop,
        },
    );
}

fn unlock_file_names(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    unlock_vault_file_names(window, vault);
}

fn unlock_vault_file_names(window: HWND, vault: VaultId) {
    unlock_scope(window, vault, VaultUnlock::Desktop);
}

fn ready_assigned_folders(
    ready: &[vault_protocol::broker::catalog::Entry],
    assigned: &[[u8; 16]],
) -> Vec<[u8; 16]> {
    ready
        .iter()
        .map(|entry| entry.id)
        .filter(|id| assigned.is_empty() || assigned.contains(id))
        .collect()
}

fn unlock_scope(window: HWND, vault: VaultId, destination: VaultUnlock) {
    // ADR 0776: the existing request remains authoritative until the broker
    // reports its terminal state and the desktop drops the monitor.
    if OPEN_MONITOR.with_borrow(|monitor| {
        monitor
            .as_ref()
            .is_some_and(|monitor| monitor.subject.is_vault_unlock(vault, destination))
    }) {
        status(window, "The vault is already unlocked or unlocking.");
        return;
    }
    // The last lock's result no longer describes the vault once it unlocks.
    set_label(window, LOCK_STATUS_LABEL, "");
    // Setup records outlive a folder's policy row, so the folders assigned
    // in the loaded policy decide which ready folder this unlock means.
    let assigned: Vec<[u8; 16]> = DASHBOARD_POLICY.with_borrow(|policy| {
        policy
            .iter()
            .filter_map(|row| match row {
                protected_policy::Row::Folder { collection, .. } => Some(*collection),
                _ => None,
            })
            .collect()
    });
    run_request(window, "Preparing file name approval…", move || {
        if !matches!(destination, VaultUnlock::Desktop) {
            let dedicated = vault_cli::request_setup_collections(SetupRequest {
                kind: SetupKind::ReadyDedicatedFolders,
                vault,
                after: None,
            })?;
            let ready = ready_assigned_folders(&dedicated.entries, &assigned);
            let complete = !dedicated.more || !assigned.is_empty();
            if let [collection] = ready.as_slice()
                && complete
            {
                return Ok(Completed::Open {
                    receipt: vault_cli::unlock_protected_folder(vault, *collection)?,
                    subject: OpenSubject::ProtectedFolder(vault),
                });
            }
            if ready.len() > 1 || !complete {
                return Err(
                    "Several protected folders are ready. Select Home, then Unlock to choose one.",
                );
            }
            // An assigned root awaiting its first file must never fall back
            // to opening the vault's imported or unrelated files.
            let request = SetupRequest {
                kind: SetupKind::FirstFile,
                vault,
                after: None,
            };
            let page = vault_cli::request_setup_collections(request)?;
            if !page.entries.is_empty() {
                return Ok(Completed::SetupCollections {
                    request,
                    page,
                    entry: CollectionSetupEntry::ManageFolders,
                });
            }
        }
        let mut page = request_metadata_resources(resources::Request { vault, after: None })?;
        let mut resources = Vec::new();
        loop {
            resources.extend(page.entries.iter().map(|entry| entry.resource.0));
            let limit = vault_protocol::folder::MAX_FILES;
            if resources.len() > limit || (resources.len() == limit && page.more) {
                return Err("This vault exceeds the protected folder approval file limit.");
            }
            if !page.more {
                break;
            }
            let after = page
                .entries
                .last()
                .ok_or("The protected folder page was incomplete.")?
                .resource;
            page = request_metadata_resources(resources::Request {
                vault,
                after: Some(after),
            })?;
        }
        if resources.is_empty() {
            if !matches!(destination, VaultUnlock::Desktop) {
                return Ok(Completed::ExplorerSetup(vault));
            }
            return Err("This account has no file name access in the selected vault.");
        }
        resources.sort_unstable();
        let (receipt, explorer) = destination.submit(
            || vault_cli::submit_explorer_folder_with_outcome(vault, &resources),
            || submit_folder(vault, None, &resources),
        )?;
        Ok(Completed::Open {
            receipt,
            subject: OpenSubject::VaultFiles(vault, resources.len(), explorer),
        })
    });
}

#[cfg(test)]
#[test]
fn repeated_vault_unlock_matches_only_the_same_scope_and_presentation() {
    let vault = VaultId([1; 16]);
    let current = OpenSubject::VaultFiles(vault, 2, true);

    assert!(current.is_vault_unlock(vault, VaultUnlock::Explorer));
    assert!(current.is_vault_unlock(vault, VaultUnlock::Startup));
    assert!(!current.is_vault_unlock(vault, VaultUnlock::Desktop));
    assert!(!current.is_vault_unlock(VaultId([2; 16]), VaultUnlock::Explorer));
    assert!(!OpenSubject::Folder(vault, 2).is_vault_unlock(vault, VaultUnlock::Explorer));
}

#[cfg(test)]
#[test]
fn startup_unlock_uses_one_confirmed_intake() {
    let receipt = OpenReceipt {
        request: vault_protocol::RequestId([1; 16]),
        session: vault_protocol::SessionId([2; 16]),
    };

    assert_eq!(
        VaultUnlock::Startup.submit(|| Ok(receipt), || panic!("second intake")),
        Ok((receipt, true))
    );
    assert_eq!(
        VaultUnlock::Startup.submit(|| Err(FolderIntakeError::Denied), || Ok(receipt)),
        Ok((receipt, false))
    );
    assert_eq!(
        VaultUnlock::Startup.submit(
            || Err(FolderIntakeError::Unconfirmed),
            || panic!("the first attempt may already have opened a prompt"),
        ),
        Err(FolderIntakeError::Unconfirmed.message())
    );
    assert_eq!(
        VaultUnlock::Explorer.submit(
            || Err(FolderIntakeError::Denied),
            || panic!("an Explorer request cannot fall back to desktop-only access"),
        ),
        Err(FolderIntakeError::Denied.message())
    );
}

fn request_folder_view(window: HWND, folder: FolderLaunch) {
    close_locked_page(window);
    run_request(window, "Checking folder access…", move || {
        let (receipt, subject) = match folder.scope {
            FolderLaunchScope::Resources(resources) => (
                submit_folder(folder.vault, folder.profile, &resources)?,
                OpenSubject::Folder(folder.vault, resources.len()),
            ),
            FolderLaunchScope::Migrated { collection, anchor } => {
                let explorer = folder.presentation.uses_explorer();
                let submit = match folder.presentation {
                    FolderPresentation::OpenInExplorer => submit_scoped_explorer_migrated_folder,
                    _ => submit_migrated_folder_with_outcome,
                };
                match submit(folder.vault, folder.profile, collection, anchor) {
                    Ok(receipt) => (
                        receipt,
                        OpenSubject::MigratedFolder(MigratedFolderShortcut {
                            vault: folder.vault,
                            profile: folder.profile,
                            collection,
                            anchor,
                            presentation: folder.presentation,
                        }),
                    ),
                    Err(FolderIntakeError::Denied) if !explorer => {
                        let denied =
                            "The selected folder has no eligible protected view for this account.";
                        let review = read_migration_review(&folder, || Err(denied));
                        if let Ok(
                            review @ (MigrationReview::Verified { .. }
                            | MigrationReview::Resume { .. }),
                        ) = review
                        {
                            return Ok(Completed::MigrationReview { folder, review });
                        }
                        return Err(denied);
                    }
                    Err(error) => return Err(error.message()),
                }
            }
        };
        Ok(Completed::Open { receipt, subject })
    });
}

fn open_collection_setup(window: HWND, kind: SetupKind) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(window, "Choose a vault before starting folder setup.");
        return;
    };
    list_setup_collections(
        window,
        SetupRequest {
            vault,
            after: None,
            kind,
        },
        CollectionSetupEntry::ManageFolders,
    );
}

fn show_explorer_setup(window: HWND, vault: VaultId) {
    const FIRST_FILE: i32 = 2008;
    const EXISTING_FOLDER: i32 = 2009;
    let choice = dialogs::action_cards(
        window,
        localized_wide!("Mexasafe · Folder setup", "Mexasafe · Configurar carpeta"),
        localized_wide!(
            "Add files or folders to Mexasafe",
            "Agregar archivos o carpetas a Mexasafe"
        ),
        home::tr(
            "Set up the dedicated Mexasafe folder or protect an existing folder.",
            "Configura la carpeta de Mexasafe o protege una carpeta existente.",
        ),
        &[
            dialogs::task_button(
                FIRST_FILE,
                localized_wide!(
                    "Set up the Mexasafe folder",
                    "Configurar la carpeta Mexasafe"
                ),
            ),
            dialogs::task_button(
                EXISTING_FOLDER,
                localized_wide!(
                    "Protect an existing folder",
                    "Proteger una carpeta existente"
                ),
            ),
        ],
    );
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
        return;
    }
    match choice {
        Ok(FIRST_FILE) => open_collection_setup(window, SetupKind::FirstFile),
        Ok(EXISTING_FOLDER) => open_collection_setup(window, SetupKind::FolderMigration),
        Ok(_) => {}
        Err(reason) => status(window, reason),
    }
}

fn list_setup_collections(window: HWND, request: SetupRequest, entry: CollectionSetupEntry) {
    run_request(
        window,
        crate::window::home::tr(
            "Checking assigned folders…",
            "Consultando carpetas asignadas…",
        ),
        move || {
            vault_cli::request_setup_collections(request).map(|page| Completed::SetupCollections {
                request,
                page,
                entry,
            })
        },
    );
}

fn show_setup_collections(
    window: HWND,
    request: SetupRequest,
    page: broker_catalog::Page,
    entry: CollectionSetupEntry,
) {
    let (heading, description, empty) = match request.kind {
        SetupKind::ReadyDedicatedFolders => return,
        SetupKind::FirstFile => (
            localized_wide!(
                "Set up the Mexasafe folder",
                "Configurar la carpeta Mexasafe"
            ),
            localized_wide!(
                "Choose a folder assigned to you. You will need its offline recovery package and separate unlock key.",
                "Elige una carpeta asignada. Necesitarás el paquete de recuperación sin conexión y la clave por separado."
            ),
            crate::window::home::tr(
                "No Mexasafe folder setup is assigned to this account for the selected vault.",
                "Esta cuenta no tiene carpetas asignadas en la bóveda seleccionada.",
            ),
        ),
        SetupKind::FolderMigration => (
            localized_wide!(
                "Protect an existing folder",
                "Proteger una carpeta existente"
            ),
            localized_wide!(
                "Choose an assigned folder. Mexasafe imports all of its files and subfolders, whatever their type.",
                "Elige una carpeta asignada. Mexasafe importa todos sus archivos y subcarpetas, sin importar el tipo."
            ),
            home::tr(
                "No existing folders are assigned to this account for protection in this vault.",
                "Esta cuenta no tiene carpetas existentes asignadas para proteger en esta bóveda.",
            ),
        ),
        SetupKind::PendingFolderMigrations => (
            localized_wide!("Protect another folder", "Proteger otra carpeta"),
            localized_wide!(
                "Choose an assigned folder with an unfinished or new import.",
                "Elige una carpeta asignada para iniciar o reanudar la importación."
            ),
            home::tr(
                "There are no other folder imports assigned to this account for the selected vault.",
                "Esta cuenta no tiene otras carpetas pendientes de importar en la bóveda seleccionada.",
            ),
        ),
        SetupKind::ImportedFolders => (
            localized_wide!("Open an imported folder", "Abrir una carpeta importada"),
            localized_wide!(
                "Select the protected folder to open in File Explorer.",
                "Elige la carpeta protegida para abrirla en el Explorador."
            ),
            home::tr(
                "There are no verified imported folders assigned to this account for the selected vault.",
                "Esta cuenta no tiene carpetas importadas y verificadas en la bóveda seleccionada.",
            ),
        ),
    };
    if page.entries.is_empty() {
        status(window, empty);
        return;
    }
    let mut labels: Vec<_> =
        page.entries
            .iter()
            .map(|entry| {
                if matches!(
                    request.kind,
                    SetupKind::FolderMigration
                        | SetupKind::ImportedFolders
                        | SetupKind::PendingFolderMigrations
                ) && !page.entries.iter().any(|other| {
                    other.id != entry.id && other.label.eq_ignore_ascii_case(&entry.label)
                }) {
                    entry.label.clone()
                } else {
                    format!("{}  ·  {:032x}", entry.label, u128::from_be_bytes(entry.id))
                }
            })
            .collect();
    if page.more {
        labels.push(home::tr("More folders…", "Más carpetas…").to_owned());
    }
    let choice = if labels.len() == 1 {
        Ok(Some(0))
    } else {
        dialogs::choose_option(
            window,
            heading,
            description,
            &labels,
            (labels.len() == 1).then_some(0),
        )
    };
    // SAFETY: the modal dialog can process messages that close its owner.
    if unsafe { IsWindow(window) } == 0
        || read_id(window, VAULT_FIELD).map(VaultId) != Some(request.vault)
    {
        return;
    }
    match choice {
        Ok(Some(index)) if index == page.entries.len() && page.more => {
            let next = SetupRequest {
                after: page.entries.last().map(|entry| entry.id),
                ..request
            };
            list_setup_collections(window, next, entry);
        }
        Ok(Some(index)) => {
            if let Some(collection_entry) = page.entries.get(index) {
                let vault = request.vault;
                let collection = collection_entry.id;
                match request.kind {
                    SetupKind::ReadyDedicatedFolders => {}
                    SetupKind::FirstFile => check_dedicated_setup(
                        window,
                        first_import::Scope { vault, collection },
                        entry == CollectionSetupEntry::ChooseRecoveryPackage,
                    ),
                    SetupKind::FolderMigration | SetupKind::PendingFolderMigrations => {
                        request_migration_review(
                            window,
                            FolderLaunch {
                                vault,
                                profile: None,
                                scope: FolderLaunchScope::Migrated {
                                    collection,
                                    anchor: None,
                                },
                                presentation: FolderPresentation::MigrationReview,
                            },
                        )
                    }
                    SetupKind::ImportedFolders => request_folder_view(
                        window,
                        FolderLaunch {
                            vault,
                            profile: None,
                            scope: FolderLaunchScope::Migrated {
                                collection,
                                anchor: None,
                            },
                            presentation: FolderPresentation::OpenInExplorer,
                        },
                    ),
                }
            }
        }
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn open_file_copy(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some((vault, anchor)) = resource_scope(window) else {
        ask_for_file(window, home::tr("Import files", "Importar archivos"));
        return;
    };
    open_file_copy_for(
        window,
        file_copy::Destination::anchored(vault, anchor),
        false,
    );
}

fn open_file_copy_for(window: HWND, destination: file_copy::Destination, offers_folder: bool) {
    match file_copy::prepare(window, offers_folder) {
        Ok(Some(selection)) => run_request(
            window,
            home::tr(
                "Preparing the copy request. Review the hardware-key prompt when it appears.",
                "Preparando la solicitud de copia. Revisa la solicitud de la llave cuando aparezca.",
            ),
            move || {
                Ok(Completed::FileCopies(file_copy::submit(
                    destination,
                    selection,
                )))
            },
        ),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn queue_folder_handoff(window: HWND, handoff: PendingFolderHandoff) {
    PENDING_FOLDER_HANDOFF.set(Some(handoff));
    // SAFETY: The owner is the live launcher window on the UI thread.
    if unsafe { SetTimer(window, FOLDER_HANDOFF_TIMER, 150, None) } == 0 {
        PENDING_FOLDER_HANDOFF.set(None);
        status(
            window,
            match handoff.kind {
                FolderHandoff::Import => home::tr(
                    "In Mexasafe, select a file in More options, then choose Import files again.",
                    "En Mexasafe, selecciona un archivo en Más opciones y vuelve a elegir Importar archivos.",
                ),
                FolderHandoff::AppReview => home::tr(
                    "In Mexasafe, open Folders, programs and choose Request app approval again.",
                    "En Mexasafe, abre Carpetas y programas y vuelve a elegir Solicitar autorización para un programa.",
                ),
                FolderHandoff::ManageVault => home::tr(
                    "In Mexasafe, open Folders, programs again.",
                    "En Mexasafe, vuelve a abrir Carpetas y programas.",
                ),
            },
        );
    }
}

fn poll_folder_handoff(window: HWND) {
    let Some(handoff) = PENDING_FOLDER_HANDOFF.get() else {
        return;
    };
    let same_vault = !LOCKED_PAGE.with_borrow(Option::is_some)
        && !LOCK_REQUEST.with_borrow(Option::is_some)
        && read_id(window, VAULT_FIELD).map(VaultId) == Some(handoff.vault);
    // SAFETY: The enabled state tracks whether a native dialog currently owns the launcher.
    if same_vault
        && (SERVICE_DIALOG.get()
            || SERVICE_PAGE.with_borrow(Option::is_some)
            || REQUEST.with_borrow(Option::is_some)
            || unsafe { IsWindowEnabled(window) } == 0)
    {
        return;
    }
    discard_folder_handoff(window);
    if same_vault {
        if matches!(
            handoff.kind,
            FolderHandoff::AppReview | FolderHandoff::ManageVault
        ) {
            if metadata_mode(window) {
                // SAFETY: This checkbox and the selected resource belong to the launcher.
                unsafe {
                    SendMessageW(
                        GetDlgItem(window, i32::from(METADATA_MODE)),
                        BM_SETCHECK,
                        BST_UNCHECKED as usize,
                        0,
                    );
                }
                change_mode(window);
            }
            set_resource(window, Some(handoff.resource));
        }
        match handoff.kind {
            FolderHandoff::Import => open_file_copy_for(
                window,
                file_copy::Destination::anchored(handoff.vault, handoff.resource),
                false,
            ),
            FolderHandoff::AppReview => {
                let request = profiles::Request {
                    vault: handoff.vault,
                    resource: handoff.resource,
                    after: None,
                };
                run_request(
                    window,
                    home::tr(
                        "Checking the selected file for app review…",
                        "Revisando el archivo seleccionado para autorizar el programa…",
                    ),
                    move || {
                        request_profiles(request)?;
                        Ok(Completed::AppReviewReady(request))
                    },
                );
            }
            FolderHandoff::ManageVault => {
                status(window, "");
                open_vault_management(window);
            }
        }
    }
}

fn discard_folder_handoff(window: HWND) {
    if PENDING_FOLDER_HANDOFF.replace(None).is_some() {
        // SAFETY: The timer belongs to the current launcher window.
        unsafe { KillTimer(window, FOLDER_HANDOFF_TIMER) };
    }
}

fn open_copy_status(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Select the vault associated with the import receipt.",
                "Selecciona la bóveda del comprobante de importación.",
            ),
        );
        return;
    };
    match file_copy::enter_ticket(window) {
        Ok(Some(ticket)) => check_copy_status(window, vault, ticket, None),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn check_copy_status(
    window: HWND,
    vault: VaultId,
    ticket: vault_protocol::RequestId,
    folder_source: Option<zeroize::Zeroizing<String>>,
) {
    start_request(window, move || {
        file_copy::check(vault, ticket, folder_source).map(Completed::FileCopies)
    });
}

fn open_database(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(window, "Enter a vault ID to request database access.");
        return;
    };
    const READ: i32 = 1400;
    const WRITE: i32 = 1401;
    const READ_WRITE: i32 = 1402;
    const ENTER_ID: i32 = 1403;
    const RECOVERY: i32 = 1404;
    let mut resource = None;
    loop {
        let mut buttons = vec![
            dialogs::task_button(READ, w!("Read only")),
            dialogs::task_button(WRITE, w!("Write only")),
            dialogs::task_button(READ_WRITE, w!("Read and write")),
        ];
        let vault_id = u128::from_be_bytes(vault.0);
        let content = if let Some(resource) = resource {
            format!(
                "Vault ID {vault_id:032x}\nDatabase resource ID {}\n\nChoose the permissions to request for this database session.",
                identifier_text(resource)
            )
        } else {
            buttons.push(dialogs::task_button(ENTER_ID, w!("Enter a database ID")));
            buttons.push(dialogs::task_button(RECOVERY, w!("Database recovery")));
            format!(
                "Vault ID {vault_id:032x}\n\nChoose an access scope to find databases you have permission to use."
            )
        };
        let choice = dialogs::task_dialog(
            window,
            w!("Mexasafe · Protected database"),
            w!("Request database access"),
            &content,
            &buttons,
            false,
        );
        let access = match choice {
            Ok(READ) => Access::Read,
            Ok(WRITE) => Access::Write,
            Ok(READ_WRITE) => Access::ReadWrite,
            Ok(RECOVERY) if resource.is_none() => {
                check_database_recovery(window, vault);
                return;
            }
            Ok(ENTER_ID) if resource.is_none() => {
                match dialogs::enter_identifier(window, dialogs::IdentifierPrompt::DatabaseResource)
                {
                    Ok(Some(id)) => resource = Some(ResourceId(id)),
                    Ok(None) => return,
                    Err(reason) => return status(window, reason),
                }
                continue;
            }
            Ok(_) => return,
            Err(reason) => return status(window, reason),
        };
        if let Some(resource) = resource {
            check_database_permissions(window, vault, resource, access);
        } else {
            browse_databases(window, vault, access, None);
        }
        return;
    }
}

fn check_database_recovery(window: HWND, vault: VaultId) {
    run_request(window, "Checking vault backup verification…", move || {
        Ok(Completed::DatabaseRecovery(
            vault,
            request_backup_verification(vault),
        ))
    });
}

fn browse_databases(window: HWND, vault: VaultId, access: Access, after: Option<ResourceId>) {
    run_request(window, "Checking database access…", move || {
        let page = request_database_resources(resources::Request { vault, after }, access)?;
        Ok(Completed::Databases {
            vault,
            access,
            page,
        })
    });
}

fn check_database_permissions(window: HWND, vault: VaultId, resource: ResourceId, access: Access) {
    let Some(before) = u128::from_be_bytes(resource.0).checked_sub(1) else {
        status(
            window,
            "Enter the database ID: 32 characters, digits 0–9 and letters a–f.",
        );
        return;
    };
    // Discovery is sorted by opaque ID. Starting immediately before the target
    // makes it the first entry if that exact database is available in the scope.
    let request = resources::Request {
        vault,
        after: (before != 0).then_some(ResourceId(before.to_be_bytes())),
    };
    run_request(
        window,
        "Checking configured database permissions…",
        move || {
            let available = dialogs::DatabasePermissions::SCOPES.map(|scope| {
                request_database_resources(request, scope).ok().map(|page| {
                    page.entries
                        .first()
                        .is_some_and(|entry| entry.resource == resource)
                })
            });
            Ok(Completed::DatabasePermissions {
                vault,
                database: dialogs::DatabasePermissions {
                    resource,
                    requested: access,
                    available,
                },
            })
        },
    );
}

fn submit_database(window: HWND, vault: VaultId, resource: ResourceId, access: Access) {
    start_request(window, move || {
        let receipt = submit_database_open(vault, resource, access)?;
        Ok(Completed::Open {
            receipt,
            subject: OpenSubject::Database(resource, access),
        })
    });
}

fn check_first_import(window: HWND, scope: first_import::Scope) {
    start_request(window, move || {
        let state = inspect_state(Kind::Document, scope.vault, scope.collection)?;
        Ok(Completed::FirstImport {
            scope,
            state,
            source: None,
        })
    });
}

fn check_dedicated_setup(window: HWND, scope: first_import::Scope, choose_recovery_package: bool) {
    run_request(
        window,
        home::tr("Checking folder setup…", "Revisando la carpeta…"),
        move || {
            let state = inspect_state(Kind::DedicatedRoot, scope.vault, scope.collection)?;
            if state == import::State::NoSetupRecord {
                let first = inspect_state(Kind::Document, scope.vault, scope.collection)?;
                if first != import::State::NoSetupRecord {
                    return Ok(Completed::FirstImport {
                        scope,
                        state: first,
                        source: None,
                    });
                }
            }
            Ok(Completed::DedicatedSetup {
                scope,
                state,
                choose_recovery_package,
            })
        },
    );
}

fn submit_dedicated_setup(window: HWND, scope: first_import::Scope) {
    let offline = match dialogs::select_offline(window) {
        Ok(Some(offline)) => offline,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault) {
        return;
    }
    run_request(
        window,
        home::tr(
            "Checking your recovery files. Approve with your security key when Windows asks.",
            "Comprobando tus archivos de recuperación. Aprueba con tu llave cuando Windows lo pida.",
        ),
        move || {
            let state = start_setup(
                Kind::DedicatedRoot,
                scope.vault,
                scope.collection,
                "",
                offline.read()?,
                None,
            )?;
            Ok(Completed::DedicatedSetup {
                scope,
                state,
                choose_recovery_package: false,
            })
        },
    );
}

fn open_file_status(window: HWND, kind: file_actions::Kind) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    match file_actions::enter_ticket(window, kind, read_id(window, VAULT_FIELD).map(VaultId)) {
        Ok(Some(action)) => submit_file_action(window, action),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn open_delete_file(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some((vault, resource)) = resource_scope(window) else {
        ask_for_file(window, "Delete from vault");
        return;
    };
    let Some(current) = read_id(window, VERSION_FIELD).map(VersionId) else {
        status(
            window,
            "Choose Advanced options… and enter the file's current version, then choose Delete from vault again.",
        );
        return;
    };
    let scope = delete::Start {
        vault,
        resource,
        current,
    };
    match file_actions::confirm_delete(window, scope) {
        Ok(true) => submit_file_action(
            window,
            file_actions::Request::Delete(delete::Request::Start(scope)),
        ),
        Ok(false) => {}
        Err(reason) => status(window, reason),
    }
}

fn open_restore_deleted(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let Some((vault, resource)) = resource_scope(window) else {
        status(
            window,
            "Choose Advanced options… and enter the deleted file's resource ID, then choose Restore deleted file again.",
        );
        return;
    };
    match file_actions::prepare_deleted_restore(window, vault, resource) {
        Ok(Some(action)) => submit_file_action(window, action),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn submit_file_action(window: HWND, action: file_actions::Request) {
    let message = match action {
        file_actions::Request::Delete(delete::Request::Start(_)) => {
            "Requesting deletion. Review the hardware approval prompt when it appears."
        }
        file_actions::Request::RestoreDeleted(_) => {
            "Requesting recovery. Review the hardware approval prompt when it appears."
        }
        _ => "Checking the receipt with the installed service…",
    };
    run_request(window, message, move || {
        let (kind, receipt) = action.exchange()?;
        Ok(Completed::FileAction(kind, receipt, action.vault()))
    });
}

fn submit_first_import(window: HWND, scope: first_import::Scope, source: Option<String>) {
    let input = match source {
        Some(source) => first_import::choose_package(window, source),
        None => first_import::prepare(window, scope),
    };
    let inputs = match input {
        Ok(Some(inputs)) => inputs,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault) {
        return;
    }
    run_request(
        window,
        "Requesting file import. Review and approve the Windows hardware-key prompt when it appears.",
        move || {
            let state = start_setup(
                Kind::Document,
                scope.vault,
                scope.collection,
                &inputs.source,
                inputs.offline.read()?,
                None,
            )?;
            let source =
                (state == import::State::RecoveryMaterialRejected).then_some(inputs.source);
            Ok(Completed::FirstImport {
                scope,
                state,
                source,
            })
        },
    );
}

fn request_migration_review(window: HWND, folder: FolderLaunch) {
    start_request(window, move || {
        let FolderLaunchScope::Migrated { collection, anchor } = &folder.scope else {
            return Err("Choose an imported folder to check its status.");
        };
        let review = read_migration_review(&folder, || {
            check_folder_view(folder.vault, *collection, folder.profile, *anchor)
        })?;
        Ok(Completed::MigrationReview { folder, review })
    });
}

fn read_migration_review(
    folder: &FolderLaunch,
    view: impl FnOnce() -> Result<(), &'static str>,
) -> Result<MigrationReview, &'static str> {
    let FolderLaunchScope::Migrated { collection, .. } = &folder.scope else {
        return Err("Choose an imported folder to check its status.");
    };
    Ok(
        match inspect_state(Kind::Folder, folder.vault, *collection)? {
            import::State::Committed(_) => MigrationReview::Verified {
                view: view(),
                source: MigrationSource::default(),
            },
            state @ (import::State::RetryRequired | import::State::FolderStagedVerified) => {
                MigrationReview::Resume {
                    staged_verified: state == import::State::FolderStagedVerified,
                    source: MigrationSource::default(),
                }
            }
            import::State::NoSetupRecord => MigrationReview::Missing,
            _ => MigrationReview::Unconfirmed,
        },
    )
}

fn open_sharing(window: HWND, show_named_recipients: bool) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    match sharing::prepare_request(
        window,
        resource_scope(window),
        show_named_recipients,
        read_id(window, VAULT_FIELD).map(VaultId),
    ) {
        Ok(Some(sharing::Selection::Share(request))) => submit_share(window, request, None),
        Ok(Some(sharing::Selection::UnlockHostingFolder { vault, collection })) => {
            run_request(
                window,
                home::tr(
                    "Requesting security key approval…",
                    "Solicitando aprobación con tu llave…",
                ),
                move || {
                    Ok(Completed::Open {
                        receipt: vault_cli::unlock_protected_folder(vault, collection)?,
                        subject: OpenSubject::ProtectedFolder(vault),
                    })
                },
            );
        }
        Ok(None) => {}
        Err(sharing::NEEDS_FILE) => ask_for_file(window, "Sharing"),
        Err(reason) => status(window, reason),
    }
}

fn submit_share(window: HWND, request: share::Request, followed_scope: Option<share::Invitation>) {
    let owner_scope = match request {
        share::Request::Start(scope) => Some(scope),
        share::Request::Status(_) => followed_scope,
        _ => None,
    };
    start_request(window, move || {
        let receipt = exchange_share(request)?;
        Ok(Completed::Sharing {
            receipt,
            owner_scope,
        })
    });
}

fn open_file_hosting(window: HWND) {
    let Some((vault, file)) = resource_scope(window) else {
        ask_for_file(window, "Host selected file");
        return;
    };
    request_hosting(window, vault, file, sharing::HostingAction::Status);
}

fn open_shared_vault(window: HWND) {
    use dialogs::{ConnectionChoice, IdentifierPrompt};
    let original = read_id(window, VAULT_FIELD).map(VaultId);
    let current = || {
        // SAFETY: The native review may dispatch messages that close its owner.
        (unsafe { IsWindow(window) }) != 0
            && REQUEST.with_borrow(Option::is_none)
            && read_id(window, VAULT_FIELD).map(VaultId) == original
    };
    let mut target = original;
    while current() {
        let vault = match target {
            Some(vault) => vault,
            None => match dialogs::enter_identifier(window, IdentifierPrompt::SharedVault) {
                Ok(Some(id)) if current() => VaultId(id),
                Ok(_) => return,
                Err(reason) => {
                    if current() {
                        status(window, reason);
                    }
                    return;
                }
            },
        };
        let choice = dialogs::connect_shared_vault(window, vault);
        if !current() {
            return;
        }
        match choice {
            Ok(ConnectionChoice::Change) => target = None,
            Ok(ConnectionChoice::Close) => return,
            Ok(ConnectionChoice::Enroll) => {
                run_request(
                    window,
                    "Checking the configured host before key setup…",
                    move || {
                        enrollment_requests::enroll_shared(vault).map(|receipt| {
                            Completed::Enrollment {
                                receipt,
                                vault: Some(vault),
                                local_setup: false,
                            }
                        })
                    },
                );
                return;
            }
            Ok(ConnectionChoice::Verify) => {
                browse_shared_files(window, resources::Request { vault, after: None }, None);
                return;
            }
            Err(reason) => {
                status(window, reason);
                return;
            }
        }
    }
}

fn browse_shared_files(
    window: HWND,
    request: resources::Request,
    ticket: Option<vault_protocol::RequestId>,
) {
    if REQUEST.with(|active| active.borrow().is_some()) {
        return;
    }
    let origin = read_id(window, VAULT_FIELD).map(VaultId);
    start_request(window, move || {
        let (ticket, page) = request_shared_browse(request, ticket)?;
        Ok(Completed::SharedFiles {
            request,
            origin,
            ticket,
            page,
        })
    });
    if ticket.is_none() {
        status(
            window,
            "Verifying the configured host. Follow the security-key prompt when it appears.",
        );
    }
}

fn open_shared_file(window: HWND) {
    let Some((vault, resource)) = resource_scope(window) else {
        ask_for_file(window, "Open shared file");
        return;
    };
    browse_shared_profiles(
        window,
        profiles::Request {
            vault,
            resource,
            after: None,
        },
        false,
    );
}

fn browse_shared_profiles(window: HWND, request: profiles::Request, choose_app: bool) {
    start_request(window, move || {
        let page = request_shared_profiles(request)?;
        Ok(Completed::SharedProfiles {
            request,
            page,
            choose_app,
        })
    });
}

fn open_shared_with_profile(window: HWND, request: profiles::Request, entry: &profiles::Entry) {
    let mode = match sharing::choose_access(window, entry) {
        Ok(Some(mode)) => mode,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if resource_scope(window) != Some((request.vault, request.resource)) {
        return;
    }
    let profile = entry.profile;
    start_request(window, move || {
        let receipt = submit_shared_view(request.vault, request.resource, profile, mode)?;
        Ok(Completed::Open {
            receipt,
            subject: OpenSubject::SharedFile(request.vault, request.resource),
        })
    });
}

fn request_hosting(window: HWND, vault: VaultId, file: ResourceId, action: sharing::HostingAction) {
    if matches!(action, sharing::HostingAction::ManageSharing) {
        open_sharing(window, false);
        return;
    }
    start_request(window, move || {
        use sharing::HostingAction;
        if let HostingAction::Start(mode) = action {
            let receipt = submit_host_snapshot(vault, file, mode)?;
            return Ok(Completed::Open {
                receipt,
                subject: OpenSubject::Hosting(vault, file),
            });
        }
        let state =
            request_host_snapshot_state(vault, file, matches!(action, HostingAction::Stop))?;
        Ok(Completed::Hosting { vault, file, state })
    });
}

fn open_security_keys(window: HWND) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
        run_request(
            window,
            crate::window::home::tr("Checking your security key…", "Verificando tu llave…"),
            move || {
                Ok(Completed::KeyMonitoring(
                    vault,
                    association_requests::monitoring(vault),
                ))
            },
        );
    } else {
        show_security_keys(window, None, None);
    }
}

fn show_security_keys(
    window: HWND,
    vault: Option<VaultId>,
    monitoring: Option<Result<bool, &'static str>>,
) {
    match enrollment::choose(window, vault, monitoring) {
        Ok(Some(action)) => submit_security_key_action(window, action),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn submit_security_key_action(window: HWND, action: enrollment::Action) {
    match action {
        enrollment::Action::ChooseVault => choose_vault(window, None, VaultChoice::SecurityKeys),
        enrollment::Action::Enroll(vault) => run_request(
            window,
            crate::window::home::tr(
                "Preparing security key setup…",
                "Preparando el registro de tu llave…",
            ),
            move || {
                enrollment_requests::enroll(vault, || {}).map(|receipt| Completed::Enrollment {
                    receipt,
                    vault: Some(vault),
                    local_setup: true,
                })
            },
        ),
        enrollment::Action::SelectDevice { vault, assisted } => select_connected_key(
            window,
            KeyAssociationScope {
                vault,
                resume_file: None,
                resume_folder: None,
                assisted,
                replacement: None,
                local_setup: false,
            },
        ),
        enrollment::Action::Check { ticket, vault } => {
            check_enrollment(window, ticket, vault, false)
        }
        enrollment::Action::Recovery(action) => submit_recovery(window, action),
    }
}

fn check_enrollment(window: HWND, ticket: RequestId, vault: Option<VaultId>, local_setup: bool) {
    start_request(window, move || {
        enrollment_requests::check(ticket).map(|receipt| Completed::Enrollment {
            receipt,
            vault,
            local_setup,
        })
    });
}

fn select_connected_key(window: HWND, scope: KeyAssociationScope) {
    run_request(
        window,
        home::tr(
            "Looking for connected security keys…",
            "Buscando llaves conectadas…",
        ),
        move || {
            Ok(Completed::ConnectedKeys(
                scope,
                enrollment::list_devices(scope.assisted),
            ))
        },
    );
}

fn associate_selected_key(window: HWND, scope: KeyAssociationScope, instance: String) {
    run_request(
        window,
        home::tr(
            "Approve the Windows administrator prompt. Keep the key connected and touch it when it lights up.",
            "Aprueba el aviso de administrador de Windows. Deja la llave conectada y tócala cuando se encienda.",
        ),
        move || {
            if let Some(credential) = scope.replacement {
                association_requests::associate_replacement(scope.vault, credential, &instance)?;
            } else if scope.assisted {
                association_requests::associate_assisted(scope.vault, &instance)?;
            } else {
                association_requests::associate(scope.vault, &instance)?;
            }
            Ok(Completed::KeyAssociated(scope))
        },
    );
}

fn submit_recovery(window: HWND, action: recovery::Action) {
    match action {
        recovery::Action::Replace {
            scope,
            files,
            already_locked,
        } => run_request(
            window,
            "Requesting recovery. Follow the Windows prompts for the replacement key when they appear.",
            move || {
                let result = match files.read() {
                    Ok(material) => Ok(recovery_requests::replace(scope, material, || {})?),
                    Err(reason) => Err(reason),
                };
                Ok(Completed::Recovery {
                    scope,
                    result,
                    already_locked,
                })
            },
        ),
        recovery::Action::Inspect(scope) => start_request(window, move || {
            let state = recovery_requests::inspect(scope)?;
            Ok(Completed::Recovery {
                scope,
                result: Ok(state),
                already_locked: false,
            })
        }),
        recovery::Action::VerifyReplacement(vault, credential) => select_connected_key(
            window,
            KeyAssociationScope {
                vault,
                resume_file: None,
                resume_folder: None,
                assisted: true,
                replacement: Some(credential),
                local_setup: false,
            },
        ),
    }
}

fn select_migration_source(window: HWND, folder: FolderLaunch, review_inventory: bool) {
    let source = match dialogs::select_source(window) {
        Ok(Some(source)) => source,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if review_inventory {
        scan_migration_source(window, folder, source);
    } else {
        submit_migration(window, folder, source, None);
    }
}

fn scan_migration_source(window: HWND, folder: FolderLaunch, source: String) {
    run_request(
        window,
        crate::window::home::tr(
            "Scanning the source folder…",
            "Analizando la carpeta de origen…",
        ),
        move || {
            let review = match inventory_requests::inspect_detailed(&source, false) {
                Ok((summary, _)) => MigrationReview::Inventory {
                    source,
                    summary,
                    permissions: None,
                },
                Err(error) => MigrationReview::InventoryBlocked {
                    source,
                    reason: error.blocker_details().ok_or_else(|| error.message())?,
                },
            };
            Ok(Completed::MigrationReview { folder, review })
        },
    );
}

fn review_migration_permissions(
    window: HWND,
    folder: FolderLaunch,
    source: String,
    summary: Summary,
) {
    run_request(
        window,
        crate::window::home::tr(
            "Checking the source inventory and Windows permissions…",
            "Revisando el inventario y los permisos de Windows…",
        ),
        move || {
            let (current, report) = match inventory_requests::inspect_detailed(&source, true) {
                Ok(review) => review,
                Err(error) => {
                    return Ok(Completed::MigrationReview {
                        folder,
                        review: MigrationReview::InventoryBlocked {
                            source,
                            reason: error.blocker_details().ok_or_else(|| error.message())?,
                        },
                    });
                }
            };
            if current != summary {
                return Ok(Completed::MigrationReview {
                    folder,
                    review: MigrationReview::InventoryBlocked {
                        source,
                        reason: crate::window::home::tr(
                            "The source changed since the inventory scan. Review the folder again.",
                            "El origen cambió tras el análisis. Revisa de nuevo la carpeta.",
                        )
                        .to_owned(),
                    },
                });
            }
            let report = report.ok_or(crate::window::home::tr(
                "The Mexasafe service did not supply a permission report.",
                "El servicio de Mexasafe no entregó el informe de permisos.",
            ))?;
            Ok(Completed::MigrationReview {
                folder,
                review: MigrationReview::Inventory {
                    source,
                    summary,
                    permissions: Some(report),
                },
            })
        },
    );
}

fn submit_migration(window: HWND, folder: FolderLaunch, source: String, reviewed: Option<Summary>) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let files = match dialogs::select_offline(window) {
        Ok(Some(files)) => files,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    let (progress, updates) = mpsc::sync_channel(1);
    run_request(
        window,
        crate::window::home::tr(
            "Waiting for folder migration approval. Originals remain in place.",
            "Falta autorizar la migración. Los originales siguen en su lugar.",
        ),
        move || {
            let FolderLaunchScope::Migrated { collection, anchor } = folder.scope else {
                return Err(crate::window::home::tr(
                    "Choose a folder to import.",
                    "Elige una carpeta para importar.",
                ));
            };
            let material = files.read()?;
            let state = start_folder(
                folder.vault,
                collection,
                &source,
                material,
                reviewed.map(|summary| summary.fingerprint),
                |update| {
                    let _ = progress.try_send(update);
                },
            )?;
            let review = match state {
                import::State::Committed(_) => MigrationReview::Verified {
                    view: check_folder_view(folder.vault, collection, folder.profile, anchor),
                    source: MigrationSource {
                        submitted_path: Some(source),
                        scan: None,
                    },
                },
                state @ (import::State::RetryRequired | import::State::FolderStagedVerified) => {
                    MigrationReview::Resume {
                        staged_verified: state == import::State::FolderStagedVerified,
                        source: MigrationSource {
                            submitted_path: Some(source),
                            scan: None,
                        },
                    }
                }
                import::State::Declined => {
                    return Err(crate::window::home::tr("Migration approval was declined. Originals remain in place.", "No se autorizó la migración. Los originales siguen en su lugar."));
                }
                import::State::FolderSourceChanged => MigrationReview::InventoryBlocked {
                    source,
                    reason: crate::window::home::tr("The source changed during the migration request. Scan it again and review the new inventory.", "El origen cambió durante la solicitud. Vuelve a analizarlo y revisa el inventario.").to_owned(),
                },
                import::State::FolderCapacityBlocked(reason) => MigrationReview::ReadinessBlocked {
                    source,
                    reviewed,
                    reason: folder_capacity_message(reason),
                },
                import::State::RecoveryMaterialRejected => MigrationReview::ReadinessBlocked {
                    source,
                    reviewed,
                    reason: crate::window::home::tr("The recovery files could not be verified. Choose the matching offline package and its separate unlock key.", "No se pudieron verificar los archivos de recuperación. Elige el paquete correspondiente y su clave de desbloqueo guardada por separado."),
                },
                import::State::Failed => {
                    return Err(
                        crate::window::home::tr("The migration could not complete. Check its status before retrying.", "No se completó la migración. Revisa su estado antes de reintentar."),
                    );
                }
                _ => MigrationReview::Unconfirmed,
            };
            Ok(Completed::MigrationReview { folder, review })
        },
    );
    if REQUEST.with(|request| request.borrow().is_some()) {
        MIGRATION_PROGRESS.with(|progress| progress.replace(Some(updates)));
    }
}

fn show_migration_review(
    window: HWND,
    review: &MigrationReview,
) -> Result<MigrationAction, &'static str> {
    use dialogs::{InventoryAction, InventoryPage};
    let show_inventory = |inventory| {
        dialogs::show_migration_inventory(window, inventory).map(|action| match action {
            InventoryAction::Close => MigrationAction::Close,
            InventoryAction::Choose => MigrationAction::Start,
            InventoryAction::Review => MigrationAction::ReviewPermissions,
            InventoryAction::Continue => MigrationAction::Continue,
            InventoryAction::Rescan => MigrationAction::Rescan,
            InventoryAction::Retry => MigrationAction::RetryReadiness,
        })
    };
    let (heading, text, action) = match review {
        MigrationReview::Missing => return show_inventory(InventoryPage::Choose),
        MigrationReview::Inventory {
            source,
            summary,
            permissions,
        } => {
            return show_inventory(InventoryPage::Scanned {
                source,
                summary: *summary,
                permissions_reviewed: permissions.is_some(),
            });
        }
        MigrationReview::InventoryBlocked { source, reason } => {
            return show_inventory(InventoryPage::ScanBlocked { source, reason });
        }
        MigrationReview::ReadinessBlocked { source, reason, .. } => {
            return show_inventory(InventoryPage::ReadinessBlocked { source, reason });
        }
        MigrationReview::Verified { view, source } => {
            let mut inventory = String::new();
            source.append_inventory(&mut inventory);
            if inventory.is_empty() {
                if let Some(path) = &source.submitted_path {
                    inventory.push_str(crate::window::home::tr(
                        "Original source folder\n",
                        "Carpeta de origen\n",
                    ));
                    inventory.push_str(path);
                } else {
                    inventory.push_str(
                        crate::window::home::tr("Select the original source folder to compare it with the inventory reviewed for migration.", "Elige la carpeta original para compararla con el inventario de la migración."),
                    );
                }
            }
            return dialogs::show_migration_result(
                window,
                *view,
                inventory.trim_start(),
                source.original_location().is_some(),
            )
            .map(|action| match action {
                dialogs::MigrationResultAction::Close => MigrationAction::Close,
                dialogs::MigrationResultAction::Open => MigrationAction::Open,
                dialogs::MigrationResultAction::AnotherFolder => MigrationAction::AnotherFolder,
                dialogs::MigrationResultAction::ReviewOriginals => MigrationAction::ReviewSource,
                dialogs::MigrationResultAction::BrowseOriginals => MigrationAction::BrowseOriginals,
                dialogs::MigrationResultAction::Shortcut => MigrationAction::Shortcut,
                dialogs::MigrationResultAction::Retry => MigrationAction::RefreshStatus,
            });
        }
        MigrationReview::Resume {
            staged_verified,
            source,
        } => {
            let mut text = if *staged_verified {
                crate::window::home::tr("The encrypted copy passed verification. Finish publishing it to make the protected view available.", "Se verificó la copia cifrada. Termina de publicarla para acceder a la vista protegida.").to_owned()
            } else {
                crate::window::home::tr("Verification is incomplete. Resume with the original source folder and the matching offline recovery files.", "La verificación está incompleta. Usa la carpeta original y sus archivos de recuperación sin conexión para continuar.").to_owned()
            };
            source.append_inventory(&mut text);
            let action = if source.review_failed() {
                text.push_str(crate::window::home::tr(
                    "\n\nReview the original source folder again to resume.",
                    "\n\nVuelve a revisar la carpeta de origen para continuar.",
                ));
                MigrationAction::Close
            } else {
                MigrationAction::Resume
            };
            (
                localized_wide!("Resume folder migration", "Reanudar migración"),
                text,
                action,
            )
        }
        MigrationReview::Unconfirmed => (
            localized_wide!(
                "Migration status unconfirmed",
                "Estado de migración sin confirmar"
            ),
            crate::window::home::tr(
                "Check the migration status again before retrying.",
                "Consulta el estado de la migración antes de reintentar.",
            )
            .into(),
            MigrationAction::Close,
        ),
    };
    const CONTINUE: i32 = 1200;
    const REVIEW_SOURCE: i32 = 1203;
    let content: Vec<_> = text.encode_utf16().chain([0]).collect();
    let mut buttons = Vec::with_capacity(2);
    if let Some(label) = match action {
        MigrationAction::Resume
            if matches!(
                review,
                MigrationReview::Resume {
                    staged_verified: true,
                    ..
                }
            ) =>
        {
            Some(localized_wide!("Finish publishing", "Terminar publicación"))
        }
        MigrationAction::Resume => Some(localized_wide!(
            "Resume verification",
            "Reanudar verificación"
        )),
        MigrationAction::Close
        | MigrationAction::AnotherFolder
        | MigrationAction::Start
        | MigrationAction::Rescan
        | MigrationAction::RetryReadiness
        | MigrationAction::Continue
        | MigrationAction::Open
        | MigrationAction::RefreshStatus
        | MigrationAction::Shortcut
        | MigrationAction::ReviewPermissions
        | MigrationAction::ReviewSource
        | MigrationAction::BrowseOriginals => None,
    } {
        buttons.push(TASKDIALOG_BUTTON {
            nButtonID: CONTINUE,
            pszButtonText: label,
        });
    }
    let source_action = match review {
        MigrationReview::Resume { source, .. } if source.review_failed() => Some(localized_wide!(
            "Choose original source folder",
            "Elegir carpeta de origen"
        )),
        MigrationReview::Resume { .. } => {
            Some(localized_wide!("Review items", "Revisar elementos"))
        }
        _ => None,
    };
    if let Some(label) = source_action {
        buttons.push(dialogs::task_button(REVIEW_SOURCE, label));
    }
    let originals_footer = match review {
        MigrationReview::Resume { .. } => {
            localized_wide!(
                "Original files remain in place, outside vault protection.",
                "Los archivos originales siguen en su lugar, fuera de la protección de la bóveda."
            )
        }
        _ => null(),
    };
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        pszWindowTitle: localized_wide!(
            "Mexasafe · Folder migration",
            "Mexasafe · Migración de carpeta"
        ),
        pszMainInstruction: heading,
        pszContent: content.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: if buttons.is_empty() {
            null()
        } else {
            buttons.as_ptr()
        },
        nDefaultButton: IDCLOSE,
        Anonymous2: TASKDIALOGCONFIG_1 {
            pszFooterIcon: if originals_footer.is_null() {
                null()
            } else {
                TD_WARNING_ICON
            },
        },
        pszFooter: originals_footer,
        ..Default::default()
    };
    let mut choice = 0;
    // SAFETY: The modal dialog borrows live configuration, button and UTF-16 buffers.
    let result = unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) };
    if result < 0 {
        return Err(crate::window::home::tr(
            "Could not display the migration review.",
            "No se pudo mostrar la revisión de la migración.",
        ));
    }
    Ok(match choice {
        CONTINUE => action,
        REVIEW_SOURCE if source_action.is_some() => MigrationAction::ReviewSource,
        _ => MigrationAction::Close,
    })
}

fn review_migration_source(window: HWND, folder: FolderLaunch, mut review: MigrationReview) {
    let selected = match &review {
        MigrationReview::Verified { source, .. } => source.submitted_path.clone(),
        MigrationReview::Resume { .. } => None,
        _ => return,
    };
    let path = match selected.map_or_else(|| dialogs::select_source(window), |path| Ok(Some(path)))
    {
        Ok(Some(path)) => path,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    run_request(
        window,
        crate::window::home::tr(
            "Checking the current source folder inventory…",
            "Revisando el inventario actual de la carpeta…",
        ),
        move || {
            let FolderLaunchScope::Migrated { collection, anchor } = &folder.scope else {
                return Err(crate::window::home::tr(
                    "Choose an imported folder to review its original files.",
                    "Elige una carpeta importada para revisar los originales.",
                ));
            };
            let inventory = review_folder_inventory(folder.vault, *collection, &path);
            let scan = Some((path, inventory));
            match &mut review {
                MigrationReview::Verified { view, source } => {
                    *view = check_folder_view(folder.vault, *collection, folder.profile, *anchor);
                    source.scan = scan;
                }
                MigrationReview::Resume { source, .. } => source.scan = scan,
                _ => {
                    return Err(crate::window::home::tr(
                        "Source review is unavailable.",
                        "No se puede revisar el origen.",
                    ));
                }
            }
            Ok(Completed::MigrationReview { folder, review })
        },
    );
}

fn active_handoff_source() -> Option<(OpenReceipt, OpenSubject)> {
    if let Some(source) = HANDOFF_MONITOR.with(|monitor| {
        let current = monitor.borrow();
        current
            .as_ref()
            .map(|open| open.can_handoff.then_some((open.receipt, open.subject)))
    }) {
        return source;
    }
    OPEN_MONITOR.with(|monitor| {
        let monitor = monitor.borrow();
        let source = monitor.as_ref().filter(|open| open.can_handoff)?;
        Some((source.receipt, source.subject))
    })
}

fn open_workspace_handoff(window: HWND) {
    let Some((source, subject)) = active_handoff_source() else {
        status(
            window,
            "Open a protected file first, then choose another program for it.",
        );
        return;
    };
    browse_workspace_handoff(window, source, subject, None, None);
}

fn browse_workspace_handoff(
    window: HWND,
    source: OpenReceipt,
    subject: OpenSubject,
    after: Option<ProfileId>,
    version: Option<VersionId>,
) {
    start_request(window, move || {
        let page = workspace_handoff_profiles(source, after, version)?;
        Ok(Completed::WorkspaceHandoffProfiles {
            source,
            subject,
            page,
        })
    });
}

fn show_workspace_handoff(
    window: HWND,
    source: OpenReceipt,
    subject: OpenSubject,
    page: profiles::WorkspaceHandoffPage,
) {
    if !active_handoff_source().is_some_and(|(active, _)| active == source) {
        status(
            window,
            "The file was closed before another program was chosen.",
        );
        return;
    }
    if page.apps.entries.is_empty() {
        status(
            window,
            "No other allowed program can open this file. Check the allowed programs and their file size limits.",
        );
        return;
    }
    match dialogs::choose_workspace_handoff(window, &page) {
        Ok(Some(dialogs::WorkspaceHandoffChoice::Open(profile, mode))) => {
            let Some(entry) = page
                .apps
                .entries
                .iter()
                .find(|entry| entry.profile == profile)
            else {
                return;
            };
            let app = entry.label.clone();
            let OpenSubject::File {
                vault, resource, ..
            } = subject
            else {
                return;
            };
            start_request(window, move || {
                let receipt =
                    submit_versioned_workspace_handoff(source, page.version, profile, mode)?;
                Ok(Completed::HandoffOpen {
                    receipt,
                    subject: OpenSubject::File {
                        vault,
                        resource,
                        mode: Some(mode),
                    },
                    app,
                    mode,
                })
            });
        }
        Ok(Some(dialogs::WorkspaceHandoffChoice::NextPage)) => {
            let after = page.apps.entries.last().map(|entry| entry.profile);
            browse_workspace_handoff(window, source, subject, after, Some(page.version));
        }
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

/// Single-file actions work on the file selected in the More options list,
/// which Home does not show: go there and say what to pick.
fn ask_for_file(window: HWND, action: &str) {
    // The list sits under the locked page on More options.
    close_locked_page(window);
    if dashboard_visible() {
        toggle_dashboard(window);
    }
    status(
        window,
        &localized_format!(
            "Select a file in the list, then choose {action} again. Unlock files… lists this vault's files.",
            "Selecciona un archivo en la lista y vuelve a elegir {action}. Abre la lista con Abrir archivos…"
        ),
    );
}

fn create_file_shortcut(window: HWND) {
    let Some((vault, resource)) = resource_scope(window) else {
        ask_for_file(
            window,
            home::tr("Create file shortcut", "Crear acceso directo"),
        );
        return;
    };
    match dialogs::select_shortcut_path(window) {
        Ok(Some(path)) => run_request(
            window,
            home::tr(
                "Checking access before creating the shortcut…",
                "Verificando el acceso antes de crear el acceso directo…",
            ),
            move || {
                write_protected_file(vault, resource, &path)?;
                Ok(Completed::FileShortcut(path))
            },
        ),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn create_mexasafe_folder(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    match dialogs::select_mexasafe_folder_location(window) {
        Ok(Some(path)) if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) => {
            run_request(
                window,
                home::tr(
                    "Creating your Mexasafe shortcut…",
                    "Creando el acceso directo a Mexasafe…",
                ),
                move || {
                    vault_cli::migration_link::write_vault_folder(vault, &path)?;
                    let result = reveal(&path);
                    Ok(Completed::ShortcutShown(path, result))
                },
            );
        }
        Ok(_) => {}
        Err(reason) => status(window, reason),
    }
}

fn open_mexasafe_explorer(window: HWND, scope: Option<vault_protocol::SessionId>) {
    if scope.is_none() {
        if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
            unlock_scope(window, vault, VaultUnlock::Explorer);
        } else {
            status(
                window,
                home::tr(
                    "Choose a vault to unlock its protected folder.",
                    "Elige una bóveda para desbloquear su carpeta protegida.",
                ),
            );
        }
        return;
    }
    run_request(
        window,
        home::tr(
            "Opening Mexasafe in File Explorer…",
            "Abriendo Mexasafe en el Explorador de archivos…",
        ),
        move || {
            open_explorer_vault(scope)?;
            Ok(Completed::ExplorerOpened)
        },
    );
}

fn create_migration_shortcut(window: HWND, folder: FolderLaunch) {
    let FolderLaunchScope::Migrated { collection, anchor } = folder.scope else {
        return;
    };
    match dialogs::select_shortcut_path(window) {
        Ok(Some(path)) => start_request(window, move || {
            let shortcut = Shortcut {
                path,
                profile: folder.profile,
                anchor,
            };
            write_published(folder.vault, collection, &shortcut)?;
            Ok(Completed::MigrationShortcut(folder, shortcut.path))
        }),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn choose_profile(window: HWND, picker: ProfilePicker) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    let scope = resource_scope(window);
    let metadata = metadata_mode(window);
    let Some((request, page, selected)) = PROFILE_PAGE.with(|current| {
        let current = current.borrow();
        let state = current.as_ref().filter(|state| {
            scope == Some((state.request.vault, state.request.resource))
                && state.metadata == metadata
                && state.needs_choice()
        })?;
        Some((state.request, state.page.clone(), state.selected))
    }) else {
        return;
    };
    let mode = match picker {
        ProfilePicker::Select => None,
        ProfilePicker::Open(mode) | ProfilePicker::Change(mode) => Some(mode),
        ProfilePicker::ResumeEdit => Some(Mode::Edit),
    };
    let active = || {
        // SAFETY: The modal loop can process messages that close the launcher.
        (unsafe { IsWindow(window) } != 0)
            && resource_scope(window) == scope
            && metadata_mode(window) == metadata
            && REQUEST.with_borrow(Option::is_none)
            && PROFILE_PAGE.with_borrow(|current| {
                current.as_ref().is_some_and(|state| {
                    state.request == request && state.metadata == metadata && state.page == page
                })
            })
    };
    let choice = match dialogs::choose_app(
        window,
        &page,
        dialogs::AppPickerScope {
            file_name: None,
            mode,
            selected,
            metadata,
            resuming: matches!(picker, ProfilePicker::ResumeEdit),
            can_return: request.after.is_some(),
        },
        active,
    ) {
        Ok(Some(choice)) => choice,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if !active() {
        return;
    }
    let selected = match choice {
        dialogs::AppChoice::Profile(profile) => profile,
        dialogs::AppChoice::NextPage => {
            if let Some(entry) = page.entries.last() {
                request_profile_page(
                    window,
                    profiles::Request {
                        after: Some(entry.profile),
                        ..request
                    },
                    metadata,
                    Some(picker),
                );
            }
            return;
        }
        dialogs::AppChoice::FirstPage => {
            request_profile_page(
                window,
                profiles::Request {
                    after: None,
                    ..request
                },
                metadata,
                Some(picker),
            );
            return;
        }
    };
    PROFILE_PAGE.with(|current| {
        let mut current = current.borrow_mut();
        if let Some(state) = current.as_mut() {
            state.selected = Some(selected);
        }
    });
    refresh_profile_controls(window);
    match picker {
        ProfilePicker::Select => {}
        ProfilePicker::Open(mode) | ProfilePicker::Change(mode) => submit(window, mode, false),
        ProfilePicker::ResumeEdit => choose_edit_source(window),
    }
}

fn metadata_mode(window: HWND) -> bool {
    // SAFETY: The checkbox belongs to this window and returns a native state.
    unsafe {
        SendMessageW(
            GetDlgItem(window, i32::from(METADATA_MODE)),
            BM_GETCHECK,
            0,
            0,
        ) == BST_CHECKED as LRESULT
    }
}

fn change_mode(window: HWND) {
    reset_browse(window);
    change_resource(window);
    set_controls(window, REQUEST.with(|request| request.borrow().is_none()));
}

fn change_resource(window: HWND) {
    reset_profiles(window);
    status(
        window,
        if resource_scope(window).is_some() {
            home::tr(
                "Use Manage vault to refresh approved apps for this file.",
                "Abre Administrar bóveda para actualizar los programas autorizados para este archivo.",
            )
        } else {
            home::tr("Select a file.", "Selecciona un archivo.")
        },
    );
}

fn choose_export_destination(window: HWND) {
    match dialogs::select_export_destination(window) {
        Ok(Some(destination)) => {
            set_label(window, DESTINATION_FIELD, &destination);
        }
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn submit_export(window: HWND) {
    if metadata_mode(window) {
        return;
    }
    let (Some(vault), Some(resource), Some(version)) = (
        read_id(window, VAULT_FIELD),
        read_id(window, RESOURCE_FIELD),
        read_id(window, VERSION_FIELD),
    ) else {
        status(
            window,
            home::tr(
                "Enter the vault, resource, and exact version IDs.",
                "Ingresa los identificadores de la bóveda, del recurso y de la versión exacta.",
            ),
        );
        return;
    };
    let mut buffer = [0u16; MAX_DESTINATION_BYTES + 2];
    // SAFETY: the buffer includes room for the terminating null.
    let length = unsafe {
        GetDlgItemTextW(
            window,
            i32::from(DESTINATION_FIELD),
            buffer.as_mut_ptr(),
            buffer.len() as i32,
        )
    };
    let Some(destination) = String::from_utf16(&buffer[..length as usize])
        .ok()
        .filter(|path| export::destination_name(path).is_some())
    else {
        status(
            window,
            home::tr(
                "Enter an absolute local destination path for the new file.",
                "Ingresa la ruta local completa del archivo nuevo.",
            ),
        );
        return;
    };
    const REQUEST_APPROVAL: i32 = 1600;
    let review = localized_format!(
        "Destination\n{destination}\n\nThis copy will be outside vault protection. Review the file and destination in the hardware approval prompt.",
        "Destino\n{destination}\n\nLa bóveda no protegerá esta copia. Revisa el archivo y el destino antes de aprobar con tu llave de seguridad."
    );
    match dialogs::task_dialog(
        window,
        localized_wide!("Mexasafe · Export a copy", "Mexasafe · Exportar una copia"),
        localized_wide!("Export a copy", "Exportar una copia"),
        &review,
        &[dialogs::task_button(
            REQUEST_APPROVAL,
            localized_wide!("Request approval", "Solicitar autorización"),
        )],
        false,
    ) {
        Ok(REQUEST_APPROVAL) => {}
        Ok(_) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    }
    start_request(window, move || {
        let vault = VaultId(vault);
        request_export(export::Request::Start(export::Start {
            vault,
            resource: ResourceId(resource),
            version: VersionId(version),
            destination: &destination,
        }))
        .map(|receipt| Completed::Export { vault, receipt })
    });
}

fn refresh_export(window: HWND) {
    if let Some((vault, receipt)) = EXPORT_RECEIPT.with(|receipt| *receipt.borrow()) {
        start_request(window, move || {
            request_export(export::Request::VaultStatus {
                vault,
                ticket: receipt.ticket,
            })
            .map(|receipt| Completed::Export { vault, receipt })
        });
    }
}

fn browse(window: HWND, next: bool) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Enter the vault ID: 32 characters, digits 0–9 and letters a–f.",
                "Ingresa los 32 caracteres del ID de la bóveda con dígitos del 0 al 9 y letras de la a a la f.",
            ),
        );
        return;
    };
    let metadata = metadata_mode(window);
    let after = if next {
        let Some(id) = BROWSE.with(|browse| {
            let state = browse.borrow();
            let (previous, previous_metadata, page) = state.as_ref()?;
            (*previous == vault && *previous_metadata == metadata && page.more)
                .then(|| page.entries.last().map(|entry| entry.resource))
                .flatten()
        }) else {
            return;
        };
        Some(id)
    } else {
        None
    };
    start_request(window, move || {
        let request = resources::Request { vault, after };
        let page = if metadata {
            request_metadata_resources(request)
        } else {
            request_resources(request)
        }?;
        Ok(Completed::Resources {
            vault,
            metadata,
            page,
        })
    });
}

fn resource_scope(window: HWND) -> Option<(VaultId, ResourceId)> {
    Some((
        VaultId(read_id(window, VAULT_FIELD)?),
        ResourceId(read_id(window, RESOURCE_FIELD)?),
    ))
}

fn browse_profiles(window: HWND, next: bool) {
    let Some((vault, resource)) = resource_scope(window) else {
        status(
            window,
            "Enter the vault and resource IDs to find applications.",
        );
        return;
    };
    let metadata = metadata_mode(window);
    let after = if next {
        let next = PROFILE_PAGE.with(|current| {
            let current = current.borrow();
            let state = current.as_ref()?;
            if (state.request.vault, state.request.resource, state.metadata)
                != (vault, resource, metadata)
                || !state.page.more
            {
                return None;
            }
            state.page.entries.last().map(|entry| entry.profile)
        });
        let Some(next) = next else { return };
        Some(next)
    } else {
        reset_profiles(window);
        None
    };
    request_profile_page(
        window,
        profiles::Request {
            vault,
            resource,
            after,
        },
        metadata,
        None,
    );
}

fn request_profile_page(
    window: HWND,
    request: profiles::Request,
    metadata: bool,
    picker: Option<ProfilePicker>,
) {
    run_request(
        window,
        "Checking which apps can open this file…",
        move || {
            let page = if metadata {
                request_metadata_profiles(request)
            } else {
                request_profiles(request)
            }?;
            Ok(Completed::Profiles {
                request,
                metadata,
                page,
                picker,
            })
        },
    );
}

fn reset_profiles(window: HWND) {
    PROFILE_PAGE.with(|current| current.take());
    refresh_profile_controls(window);
}

fn show_profiles(
    window: HWND,
    request: profiles::Request,
    metadata: bool,
    page: profiles::Page,
) -> bool {
    if resource_scope(window) != Some((request.vault, request.resource))
        || metadata_mode(window) != metadata
    {
        reset_profiles(window);
        return false;
    }
    let sole_app = request.after.is_none() && !page.more && page.entries.len() == 1;
    let selected = sole_app.then(|| page.entries[0].profile);
    PROFILE_PAGE.with(|current| {
        current.replace(Some(AppPage {
            request,
            metadata,
            page,
            selected,
        }))
    });
    status(window, "");
    true
}

fn selected_profile(window: HWND, scope: (VaultId, ResourceId)) -> Option<profiles::Entry> {
    PROFILE_PAGE.with(|current| {
        let current = current.borrow();
        let state = current.as_ref()?;
        if (state.request.vault, state.request.resource) != scope
            || state.metadata != metadata_mode(window)
        {
            return None;
        }
        state.selection().cloned()
    })
}

fn show_app_requirements(window: HWND) {
    let Some((vault, resource)) = resource_scope(window) else {
        return;
    };
    if metadata_mode(window) || REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    fetch_app_requirements(
        window,
        profiles::Request {
            vault,
            resource,
            after: None,
        },
    );
}

fn fetch_app_requirements(window: HWND, request: profiles::Request) {
    run_request(
        window,
        "Checking approved apps for this file…",
        move || {
            Ok(Completed::AppRequirements(
                request,
                request_profiles(request),
            ))
        },
    );
}

const APP_REVIEW_FOLDER_KINDS: [SetupKind; 2] =
    [SetupKind::ReadyDedicatedFolders, SetupKind::ImportedFolders];

fn list_app_review_folders(window: HWND, vault: VaultId, continuation: Option<SetupRequest>) {
    run_request(
        window,
        crate::window::home::tr(
            "Checking assigned folders…",
            "Consultando carpetas asignadas…",
        ),
        move || {
            let mut pages = Vec::with_capacity(2);
            for kind in APP_REVIEW_FOLDER_KINDS {
                let request = continuation
                    .filter(|request| request.kind == kind)
                    .unwrap_or(SetupRequest {
                        vault,
                        after: None,
                        kind,
                    });
                pages.push((request, vault_cli::request_setup_collections(request)?));
            }
            Ok(Completed::AppReviewFolders(vault, pages))
        },
    );
}

fn choose_app_review_folder(
    window: HWND,
    vault: VaultId,
    pages: Vec<(SetupRequest, broker_catalog::Page)>,
) {
    use vault_cli::app_review::Scope;

    if !current_app_review(window, vault, Scope::AdministratorChoice) {
        return;
    }
    enum Choice {
        Folder([u8; 16]),
        More(SetupRequest),
        Administrator,
    }
    let mut labels = Vec::new();
    let mut choices = Vec::new();
    let paginated = pages
        .iter()
        .any(|(request, page)| request.after.is_some() || page.more);
    for (request, page) in &pages {
        let label = match request.kind {
            SetupKind::FirstFile | SetupKind::ReadyDedicatedFolders => "Mexasafe folders",
            SetupKind::FolderMigration
            | SetupKind::ImportedFolders
            | SetupKind::PendingFolderMigrations => "imported folders",
        };
        for entry in &page.entries {
            let name = &entry.label;
            let ambiguous = pages
                .iter()
                .flat_map(|(_, page)| &page.entries)
                .any(|other| other.id != entry.id && other.label.eq_ignore_ascii_case(name));
            labels.push(if ambiguous || paginated {
                format!("{name} · {:032x}", u128::from_be_bytes(entry.id))
            } else {
                name.clone()
            });
            choices.push(Choice::Folder(entry.id));
        }
        if page.more {
            labels.push(format!("More {label}…"));
            choices.push(Choice::More(SetupRequest {
                after: page.entries.last().map(|entry| entry.id),
                ..*request
            }));
        }
    }
    labels.push(
        home::tr(
            "Let the administrator choose the folders",
            "Permitir que el administrador elija las carpetas",
        )
        .to_owned(),
    );
    choices.push(Choice::Administrator);
    let choice = dialogs::choose_option(
        window,
        localized_wide!("Choose the protected folder", "Elegir la carpeta protegida"),
        localized_wide!(
            "Choose a protected folder, or let the administrator assign the folders.",
            "Elige una carpeta protegida o permite que el administrador asigne las carpetas."
        ),
        &labels,
        None,
    );
    if !current_app_review(window, vault, Scope::AdministratorChoice) {
        return;
    }
    match choice {
        Ok(Some(index)) => match choices.get(index) {
            Some(Choice::Administrator) => {
                prepare_app_review(window, vault, Scope::AdministratorChoice, None)
            }
            Some(Choice::More(request)) => list_app_review_folders(window, vault, Some(*request)),
            Some(Choice::Folder(id)) => prepare_app_review(
                window,
                vault,
                Scope::Folder(*id),
                Some(labels[index].clone()),
            ),
            None => {}
        },
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn current_app_review(window: HWND, vault: VaultId, scope: vault_cli::app_review::Scope) -> bool {
    use vault_cli::app_review::Scope;

    read_id(window, VAULT_FIELD).map(VaultId) == Some(vault)
        && !SERVICE_PAGE.with_borrow(Option::is_some)
        && match scope {
            Scope::File(id) => {
                resource_scope(window) == Some((vault, id))
                    && !metadata_mode(window)
                    && !LOCKED_PAGE.with_borrow(Option::is_some)
            }
            Scope::Folder(_) | Scope::AdministratorChoice => true,
        }
        && !LOCK_REQUEST.with_borrow(Option::is_some)
}

fn scoped_app_review_labels(
    vault: VaultId,
    collections: impl IntoIterator<Item = [u8; 16]>,
) -> BTreeMap<[u8; 16], String> {
    let mut pending: BTreeSet<_> = collections.into_iter().collect();
    let mut labels = BTreeMap::new();
    for kind in APP_REVIEW_FOLDER_KINDS {
        let mut request = SetupRequest {
            vault,
            after: None,
            kind,
        };
        while !pending.is_empty()
            && let Ok(page) = vault_cli::request_setup_collections(request)
        {
            let next = page.entries.last().map(|entry| entry.id);
            for entry in page.entries {
                if pending.remove(&entry.id) {
                    labels.insert(entry.id, entry.label);
                }
            }
            if !page.more || next <= request.after {
                break;
            }
            request.after = next;
        }
    }
    labels
}

fn prepare_app_review(
    window: HWND,
    vault: VaultId,
    scope: vault_cli::app_review::Scope,
    folder_label: Option<String>,
) {
    use vault_cli::app_review::Scope;

    if !current_app_review(window, vault, scope) {
        return;
    }
    match dialogs::choose_app_for_review(window) {
        Ok(Some((mode, path))) if current_app_review(window, vault, scope) => {
            run_request(window, "Preparing app review request…", move || {
                match scope {
                    Scope::File(resource) => {
                        request_profiles(profiles::Request {
                            vault,
                            resource,
                            after: None,
                        })?;
                    }
                    Scope::Folder(collection) => {
                        let candidate =
                            vault_cli::app_review::folder_candidate(collection, mode, &path)?;
                        let folder_label = folder_label.or_else(|| {
                            scoped_app_review_labels(vault, [collection]).remove(&collection)
                        });
                        return Ok(Completed::FolderAppReviewReady(
                            vault,
                            candidate,
                            folder_label,
                        ));
                    }
                    Scope::AdministratorChoice => {}
                }
                let draft = vault_cli::app_review::draft(vault, scope, mode, &path)?;
                Ok(Completed::AppReviewDraft(vault, scope, draft))
            });
        }
        Ok(_) => {}
        Err(reason) => status(window, reason),
    }
}

fn list_folder_app_reviews(
    window: HWND,
    vault: VaultId,
    collection: Option<[u8; 16]>,
    mut after: Option<RequestId>,
) {
    run_request(window, "Checking app approval requests…", move || {
        let scan_until = Instant::now() + Duration::from_secs(2);
        loop {
            let reply =
                vault_cli::app_review::send(broker_app_review::Request::List { vault, after })?;
            let broker_app_review::Reply::Page { mut entries, more } = reply else {
                return Err("The service returned an unexpected app approval reply.");
            };
            let next = if more {
                let ticket = entries
                    .last()
                    .filter(|entry| after.is_none_or(|cursor| entry.ticket.0 > cursor.0))
                    .ok_or("The service returned an invalid request continuation.")?
                    .ticket;
                Some(ticket)
            } else {
                None
            };
            if let Some(collection) = collection {
                entries.retain(|entry| entry.candidate.collection == collection);
            }
            // Advance using the unfiltered page even when the folder had no entries on it.
            if next.is_some() && entries.is_empty() && Instant::now() < scan_until {
                after = next;
                continue;
            }
            let labels = scoped_app_review_labels(
                vault,
                entries.iter().map(|entry| entry.candidate.collection),
            );
            return Ok(Completed::FolderAppReviews(
                vault, collection, entries, labels, next,
            ));
        }
    });
}

fn refresh_profile_controls(window: HWND) {
    if LOCKED_PAGE.with_borrow(Option::is_some) {
        return;
    }
    let ready = REQUEST.with(|request| request.borrow().is_none());
    let metadata = metadata_mode(window);
    let scope = resource_scope(window);
    let selected_count = if metadata {
        selected_metadata_resources(window).len()
    } else {
        0
    };
    let batch = selected_count >= 2;
    let selection = selected_count != 0;
    let (choose, selected, can_edit, choose_on_edit, more, explanation) =
        PROFILE_PAGE.with(|current| {
            let current = current.borrow();
            let Some(state) = current.as_ref().filter(|state| {
                scope == Some((state.request.vault, state.request.resource))
                    && state.metadata == metadata
                    && !batch
            }) else {
                return (false, false, false, false, false, String::new());
            };
            let choose = state.needs_choice();
            let selected = state.selection();
            let editable = selected.is_some_and(|entry| entry.edit_granted);
            let choose_on_edit = choose
                && !editable
                && (state.page.more
                    || state.request.after.is_some()
                    || state.page.entries.iter().any(|entry| entry.edit_granted));
            let explanation = match selected {
                Some(entry) => {
                    localized_format!("Approved app\n{}", "Programa autorizado\n{}", entry.label)
                }
                None if state.request.after.is_some() && state.page.entries.is_empty() => home::tr(
                    "No more approved apps.\nReturn to the first page.",
                    "No hay más programas.\nVuelve al inicio.",
                )
                .into(),
                None if choose => {
                    home::tr("Choose an approved app.", "Elige un programa autorizado.").into()
                }
                None if metadata => home::tr(
                    "No approved app can show details.",
                    "No hay programas para ver detalles.",
                )
                .into(),
                None => home::tr(
                    "No approved app can open this file.",
                    "No hay programas para abrirlo.",
                )
                .into(),
            };
            (
                choose,
                selected.is_some(),
                editable || choose_on_edit,
                choose_on_edit,
                state.page.more,
                explanation,
            )
        });
    set_label(window, APP_AVAILABILITY_LABEL, &explanation);
    let choose_on_open = !metadata && choose && !selected;
    set_label(
        window,
        VIEW_BUTTON,
        if metadata {
            home::tr("Request metadata", "Ver metadatos")
        } else if choose_on_open {
            home::tr("Open…", "Abrir…")
        } else {
            home::tr("Open", "Abrir")
        },
    );
    set_label(
        window,
        EDIT_BUTTON,
        if choose_on_edit {
            home::tr("Open for editing…", "Abrir para editar…")
        } else {
            home::tr("Open for editing", "Abrir para editar")
        },
    );
    set_label(
        window,
        PROFILE_PICKER,
        if selected {
            home::tr("Change app…", "Cambiar…")
        } else {
            home::tr("Choose app…", "Elegir programa…")
        },
    );
    // SAFETY: these controls are children of this desktop window.
    unsafe {
        let show_open = metadata || selected || choose_on_open;
        // The dashboard covers the file browser; set_controls shows these again on return.
        let page = !dashboard_visible();
        for (control, visible) in [
            (RESOURCE_LIST, !metadata),
            (METADATA_LIST, metadata),
            (FILE_COLUMN, !metadata),
            (ACCESS_COLUMN, !metadata),
            (VIEW_BUTTON, show_open || demo_active()),
            (EDIT_BUTTON, (!metadata && can_edit) || demo_active()),
            (FOLDER_BUTTON, selection),
            (PROFILE_PICKER, choose && selected),
        ] {
            ShowWindow(
                GetDlgItem(window, i32::from(control)),
                if visible && page { SW_SHOWNA } else { SW_HIDE },
            );
        }
        EnableWindow(
            GetDlgItem(window, i32::from(FOLDER_BUTTON)),
            i32::from(ready && selection),
        );
        EnableWindow(
            GetDlgItem(window, i32::from(RESOURCE_FIELD)),
            i32::from(ready && !batch),
        );
        EnableWindow(
            GetDlgItem(window, i32::from(PROFILE_PICKER)),
            i32::from(ready && choose),
        );
        let menu = GetSubMenu(GetMenu(window), VAULT_MENU_POSITION as i32);
        if !menu.is_null() {
            for (id, enabled) in [
                (PROFILES_BUTTON, ready && !batch && scope.is_some()),
                (
                    APP_REQUIREMENTS_BUTTON,
                    ready && !metadata && scope.is_some(),
                ),
                (NEXT_PROFILES_BUTTON, ready && more),
            ] {
                EnableMenuItem(
                    menu,
                    u32::from(id),
                    if enabled { MF_ENABLED } else { MF_GRAYED },
                );
            }
        }
        EnableWindow(
            GetDlgItem(window, i32::from(VIEW_BUTTON)),
            i32::from(ready && (selected || choose_on_open)),
        );
        EnableWindow(
            GetDlgItem(window, i32::from(EDIT_BUTTON)),
            i32::from(ready && !metadata && can_edit),
        );
    }
}

fn start_lock(window: HWND) {
    if LOCK_REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    discard_folder_handoff(window);
    // SAFETY: the timer is attached to the live desktop window.
    if unsafe { SetTimer(window, LOCK_TIMER, 50, None) } == 0 {
        set_label(
            window,
            LOCK_STATUS_LABEL,
            home::tr(
                "Could not prepare the lock request.",
                "No se pudo preparar el bloqueo.",
            ),
        );
        return;
    }
    let (send, receive) = mpsc::sync_channel(1);
    if thread::Builder::new()
        .name("mexasafe-desktop-lock".into())
        .spawn(move || {
            let _ = send.send(lock_sign_in());
        })
        .is_err()
    {
        // SAFETY: the timer was created for this window above.
        unsafe { KillTimer(window, LOCK_TIMER) };
        set_label(
            window,
            LOCK_STATUS_LABEL,
            home::tr(
                "Could not send the lock request.",
                "No se pudo solicitar el bloqueo.",
            ),
        );
        return;
    }
    LOCK_REQUEST.with(|request| request.replace(Some(receive)));
    DASHBOARD_SESSION.with_borrow_mut(|session| *session = Default::default());
    // SAFETY: the lock button belongs to the live desktop window.
    unsafe { EnableWindow(GetDlgItem(window, i32::from(LOCK_BUTTON)), 0) };
    set_label(
        window,
        LOCK_STATUS_LABEL,
        home::tr("Locking vault access…", "Bloqueando acceso…"),
    );
    update_dashboard_controls(window);
}

fn poll_lock(window: HWND) {
    let result = LOCK_REQUEST.with(|request| {
        let request = request.borrow();
        match request.as_ref()?.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(home::tr(
                "The lock result is unconfirmed.",
                "Bloqueo sin confirmar.",
            ))),
        }
    });
    let Some(result) = result else {
        return;
    };
    LOCK_REQUEST.with(|request| request.take());
    // SAFETY: both the timer and lock button belong to this live window.
    unsafe {
        KillTimer(window, LOCK_TIMER);
        EnableWindow(GetDlgItem(window, i32::from(LOCK_BUTTON)), 1);
    }
    set_label(
        window,
        LOCK_STATUS_LABEL,
        match result {
            Ok(()) => "",
            Err(message) => message,
        },
    );
    if result.is_ok() && !SERVICE_PAGE.with_borrow(Option::is_some) {
        if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
            DASHBOARD_SESSION.with_borrow_mut(|session| session.lock_requested(vault));
            // The folder's open monitor ends next; report it as locked, not as a lapsed request.
            OPEN_MONITOR.with_borrow_mut(|monitor| {
                if let Some(monitor) = monitor.as_mut()
                    && matches!(monitor.subject, OpenSubject::ProtectedFolder(current) if current == vault)
                {
                    monitor.locked = true;
                }
            });
        }
        show_locked_page(window);
        status(
            window,
            home::tr(
                "Vault locked. Closing open protected files…",
                "Bóveda bloqueada. Cerrando los archivos protegidos…",
            ),
        );
        LOCK_CLOSING.set(true);
        if !dashboard_visible() {
            // SAFETY: the timer is attached to this window's UI thread.
            unsafe { SetTimer(window, DASHBOARD_SESSION_TIMER, 500, None) };
        }
    }
    poll_dashboard_session(window);
    update_dashboard_controls(window);
}

fn start_request(
    window: HWND,
    operation: impl FnOnce() -> Result<Completed, &'static str> + Send + 'static,
) {
    run_request(
        window,
        home::tr(
            "Contacting the installed Mexasafe service…",
            "Conectando con el servicio de Mexasafe…",
        ),
        operation,
    );
}

#[derive(Clone, Copy)]
enum VaultChoice {
    Browse,
    Unlock,
    ExplorerUnlock,
    ExplorerSetup,
    ImportedFolders,
    ManageFolders,
    SecurityKeys,
    Recover { replace: bool },
}

fn prepare_recovery(window: HWND, vault: VaultId, replace: bool) {
    match recovery::prepare(window, Some(vault), replace) {
        Ok(Some(action)) => submit_recovery(window, action),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn choose_vault(window: HWND, after: Option<VaultId>, purpose: VaultChoice) {
    run_request(
        window,
        home::tr("Checking local vaults…", "Buscando bóvedas locales…"),
        move || {
            vault_cli::request_local_vaults(after).map(|page| Completed::LocalVaults(page, purpose))
        },
    );
}

fn show_local_vaults(window: HWND, page: broker_catalog::Page, purpose: VaultChoice) {
    const FIRST_VAULT: i32 = 2000;
    const NEXT_VAULTS: i32 = FIRST_VAULT + broker_catalog::PAGE_LIMIT as i32;
    if page.entries.is_empty() {
        status(
            window,
            home::tr(
                "No local vaults are assigned to this Windows account.",
                "Esta cuenta de Windows no tiene bóvedas locales asignadas.",
            ),
        );
        return;
    }
    let labels: Vec<Vec<u16>> = page
        .entries
        .iter()
        .map(|entry| {
            let id = u128::from_be_bytes(entry.id);
            localized_format!(
                "{}\nVault {id:032x}",
                "{}\nBóveda {id:032x}",
                entry.label.replace('&', "&&")
            )
            .encode_utf16()
            .chain([0])
            .collect()
        })
        .collect();
    let mut buttons: Vec<_> = labels
        .iter()
        .enumerate()
        .map(|(index, label)| dialogs::task_button(FIRST_VAULT + index as i32, label.as_ptr()))
        .collect();
    if page.more {
        buttons.push(dialogs::task_button(
            NEXT_VAULTS,
            localized_wide!("More vaults…", "Más bóvedas…"),
        ));
    }
    let choice = if matches!(
        purpose,
        VaultChoice::ManageFolders
            | VaultChoice::Unlock
            | VaultChoice::ExplorerUnlock
            | VaultChoice::ExplorerSetup
            | VaultChoice::ImportedFolders
    ) && page.entries.len() == 1
        && !page.more
    {
        Ok(FIRST_VAULT)
    } else {
        dialogs::action_cards(
            window,
            localized_wide!(
                "Mexasafe · Choose a local vault",
                "Mexasafe · Elegir una bóveda local"
            ),
            localized_wide!("Choose a local vault", "Elegir una bóveda local"),
            if matches!(purpose, VaultChoice::Recover { .. }) {
                home::tr(
                    "Select the vault covered by your recovery package.",
                    "Selecciona la bóveda de tu paquete de recuperación.",
                )
            } else {
                home::tr(
                    "Select a vault assigned to your Windows account.",
                    "Elige una bóveda asignada a tu cuenta de Windows.",
                )
            },
            &buttons,
        )
    };
    // SAFETY: The modal dialog can process messages that close its owner.
    if unsafe { IsWindow(window) } == 0 {
        return;
    }
    match choice {
        Ok(NEXT_VAULTS) if page.more => choose_vault(
            window,
            page.entries.last().map(|entry| VaultId(entry.id)),
            purpose,
        ),
        Ok(choice) if (FIRST_VAULT..NEXT_VAULTS).contains(&choice) => {
            if let Some(entry) = page.entries.get((choice - FIRST_VAULT) as usize) {
                if let VaultChoice::Recover { replace } = purpose {
                    prepare_recovery(window, VaultId(entry.id), replace);
                    return;
                }
                if read_id(window, VAULT_FIELD).map(VaultId) != Some(VaultId(entry.id)) {
                    discard_folder_handoff(window);
                    set_label(window, RESOURCE_FIELD, "");
                    set_label(window, VERSION_FIELD, "");
                    set_label(
                        window,
                        VAULT_FIELD,
                        &format!("{:032x}", u128::from_be_bytes(entry.id)),
                    );
                }
                status(
                    window,
                    &localized_format!("{} selected.", "Selección actual — {}", entry.label),
                );
                set_label(
                    window,
                    VAULT_SUBTITLE,
                    &localized_format!(
                        "{} · Choose a file to open.",
                        "{} · Elige un archivo para abrir.",
                        entry.label
                    ),
                );
                if matches!(purpose, VaultChoice::SecurityKeys) {
                    if read_id(window, VAULT_FIELD) == Some(entry.id) {
                        open_security_keys(window);
                    }
                } else if matches!(purpose, VaultChoice::ManageFolders) {
                    open_vault_management(window);
                } else if matches!(purpose, VaultChoice::ExplorerSetup) {
                    show_explorer_setup(window, VaultId(entry.id));
                } else if matches!(purpose, VaultChoice::ImportedFolders) {
                    open_collection_setup(window, SetupKind::ImportedFolders);
                } else if matches!(purpose, VaultChoice::Unlock | VaultChoice::ExplorerUnlock) {
                    close_locked_page(window);
                    let destination = if matches!(purpose, VaultChoice::ExplorerUnlock) {
                        VaultUnlock::Explorer
                    } else {
                        VaultUnlock::Startup
                    };
                    unlock_scope(window, VaultId(entry.id), destination);
                } else {
                    close_locked_page(window);
                    browse(window, false);
                }
            }
        }
        Err(reason) => status(window, reason),
        _ => {}
    }
}

fn open_vault_activity(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Enter the vault ID to view its activity.",
                "Ingresa el ID de la bóveda para ver su actividad.",
            ),
        );
        return;
    };
    run_request(
        window,
        home::tr(
            "Loading vault activity…",
            "Cargando actividad de la bóveda…",
        ),
        move || {
            request_vault_activity(vault)
                .map(|entries| Completed::VaultActivity(vault, entries, reviewed_update().ok()))
        },
    );
}

fn open_managed_audit(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Choose a vault to review managed audit delivery.",
                "Elige una bóveda para revisar el envío de registros de auditoría.",
            ),
        );
        return;
    };
    run_request(
        window,
        home::tr(
            "Checking managed audit delivery…",
            "Revisando el envío de registros de auditoría…",
        ),
        move || {
            let delivery = vault_cli::request_audit_delivery(vault);
            let entries = delivery.and_then(|_| request_vault_activity(vault));
            Ok(Completed::ManagedAudit {
                vault,
                delivery,
                entries,
            })
        },
    );
}

fn open_policy_revision(window: HWND, vault: VaultId) {
    run_request(
        window,
        home::tr(
            "Checking the managed access revision…",
            "Revisando la versión de los permisos…",
        ),
        move || {
            Ok(Completed::PolicyRevision(
                vault,
                vault_cli::request_policy_revision(vault),
            ))
        },
    );
}

fn open_domain_review(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Choose a vault to review domain policy.",
                "Elige una bóveda para revisar la directiva del dominio.",
            ),
        );
        return;
    };
    request_domain_review(
        window,
        domain_review::Request {
            vault,
            kind: domain_review::Kind::Roles,
            offset: 0,
        },
    );
}

fn request_domain_review(window: HWND, request: domain_review::Request) {
    run_request(
        window,
        home::tr("Checking managed policy…", "Revisando la directiva…"),
        move || {
            Ok(Completed::DomainReview(
                request,
                vault_cli::request_domain_review(request),
            ))
        },
    );
}

fn set_up_recovery(window: HWND, files: recovery::RecoveryFiles) {
    run_request(
        window,
        home::tr(
            "Setting up recovery. Approve the administrator prompt; setup can take a few minutes.",
            "Configurando la recuperación. Aprueba la solicitud del administrador. Este proceso puede tardar unos minutos.",
        ),
        move || {
            dialogs::run_elevated(&files.setup, &files.parameters()).map(Completed::RecoverySetup)
        },
    );
}

fn review_vault_recovery(window: HWND, vault: VaultId, unix_seconds: u64) {
    let current = || read_id(window, VAULT_FIELD).map(VaultId) == Some(vault);
    if !current() {
        return;
    }
    match dialogs::show_restored_vault(window, unix_seconds) {
        Ok(dialogs::RestoredVaultAction::Verify) if current() && dashboard_visible() => {
            unlock_dashboard_folder(window, None)
        }
        Ok(dialogs::RestoredVaultAction::Verify) if current() => unlock_file_names(window),
        Ok(dialogs::RestoredVaultAction::ReplaceKey) if current() => {
            match recovery::prepare(window, Some(vault), true) {
                Ok(Some(action)) if current() => submit_recovery(window, action),
                Err(reason) => status(window, reason),
                _ => {}
            }
        }
        Err(reason) => status(window, reason),
        _ => {}
    }
}

fn active_protected_receipt(window: HWND) -> Option<OpenReceipt> {
    active_protected_folder(window).map(|(receipt, _)| receipt)
}

fn active_protected_folder(window: HWND) -> Option<(OpenReceipt, [u8; 16])> {
    use vault_protocol::broker::protected_session::State;
    if LOCK_REQUEST.with_borrow(Option::is_some) {
        return None;
    }
    let State::Unlocked { collection } = dashboard_session_state(window)? else {
        return None;
    };
    // The service never hands out receipts: only a session this window
    // unlocked can drive restore or stop protecting.
    let vault = read_id(window, VAULT_FIELD).map(VaultId)?;
    OPEN_MONITOR.with_borrow(|monitor| {
        let monitor = monitor.as_ref()?;
        (matches!(monitor.subject, OpenSubject::ProtectedFolder(current) if current == vault)
            && monitor.can_lock
            && monitor.control_pending.is_none())
        .then_some((monitor.receipt, collection))
    })
}

fn dashboard_session_state(
    window: HWND,
) -> Option<vault_protocol::broker::protected_session::State> {
    let vault = read_id(window, VAULT_FIELD).map(VaultId)?;
    DASHBOARD_SESSION.with_borrow(|session| session.state(vault))
}

fn poll_dashboard_session(window: HWND) {
    use vault_protocol::broker::protected_session::State;
    // Both pages poll: Home for its state line, More options for Lock now.
    if !SERVICE_PAGE.with_borrow(Option::is_some)
        && !LOCK_REQUEST.with_borrow(Option::is_some)
        && let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId)
    {
        DASHBOARD_SESSION.with_borrow_mut(|session| session.poll(vault));
        if LOCK_CLOSING.get() && dashboard_session_state(window) == Some(State::Locked) {
            LOCK_CLOSING.set(false);
            // One status line says it; the label beside Lock now would repeat it.
            status(window, LOCK_CLOSED);
            set_label(window, LOCK_STATUS_LABEL, "");
            // Catch up a missed daily backup now that the vault is locked (ADR 0817).
            if !home::backup_is_next() && !REQUEST.with_borrow(Option::is_some) {
                run_request(
                    window,
                    home::tr("Checking backup status…", "Consultando respaldos…"),
                    move || {
                        if !backup_copies::due(vault) {
                            return Ok(Completed::BackupCurrent);
                        }
                        let message = match backup_copies::catch_up(vault) {
                            Ok(outcomes) => backup_copies::summary(&outcomes),
                            Err(reason) => reason.to_owned(),
                        };
                        Ok(Completed::BackupCopies(message))
                    },
                );
            }
        }
        update_dashboard_controls(window);
    }
}

fn protected_history_request(
    mount: OpenReceipt,
    action: protected_history::Action<'_>,
) -> Result<protected_history::Reply, &'static str> {
    use vault_protocol::{broker::Refusal, windows::BrokerOpenError};
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    match vault_protocol::windows::request_machine_protected_history(
        RequestId(id),
        protected_history::Request { mount, action },
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(Refusal::Denied)) => Err(home::tr(
            "The service refused the protected file history request.",
            "El servicio rechazó la solicitud del historial del archivo.",
        )),
        Ok(Err(Refusal::Unavailable)) => Err(home::tr(
            "Protected file history is temporarily unavailable.",
            "El historial del archivo no está disponible por el momento.",
        )),
        Err(BrokerOpenError::Unconfirmed(_)) => Err(home::tr(
            "The request outcome is unconfirmed. Check the file’s history before retrying.",
            "No se confirmó el resultado. Revisa el historial del archivo antes de reintentar.",
        )),
        Err(_) => Err("Could not reach the installed Mexasafe service."),
    }
}

fn open_protected_restore(window: HWND) {
    if let Some((mount, ticket)) = PROTECTED_RESTORE_TICKET.get() {
        run_request(
            window,
            home::tr("Checking restore status…", "Consultando la restauración…"),
            move || {
                Ok(Completed::ProtectedRestore(
                    mount,
                    Some(ticket),
                    protected_restore_reply(mount, protected_history::Action::Status(ticket)),
                ))
            },
        );
        return;
    }
    let Some((mount, collection)) = active_protected_folder(window) else {
        status(
            window,
            home::tr(
                "Unlock the protected folder before restoring an earlier version.",
                "Desbloquea la carpeta protegida antes de restaurar una versión anterior.",
            ),
        );
        return;
    };
    let folder = DASHBOARD_POLICY.with_borrow(|rows| {
        rows.iter().find_map(|row| match row {
            protected_policy::Row::Folder {
                collection: id,
                path,
            } if *id == collection => Some(path.clone()),
            _ => None,
        })
    });
    let selection = if let Some(folder) = folder {
        let choices = [
            home::tr("Choose a file", "Elegir un archivo").into(),
            home::tr(
                "Recover a deleted file by path",
                "Recuperar un archivo eliminado por ruta",
            )
            .into(),
            home::tr(
                "Browse deleted files or restore the entire folder",
                "Buscar archivos eliminados o restaurar la carpeta",
            )
            .into(),
        ];
        match dialogs::choose_option(
            window,
            if home::spanish() {
                w!("Restaurar una versión anterior")
            } else {
                w!("Restore an earlier version")
            },
            if home::spanish() {
                w!("Elige un archivo de la carpeta desbloqueada.")
            } else {
                w!("Choose a file in the unlocked folder.")
            },
            &choices,
            Some(0),
        ) {
            Ok(Some(0)) => dialogs::select_protected_file(window, std::path::Path::new(&folder)),
            Ok(Some(2)) => Ok(Some(protected_history::WHOLE_FOLDER.to_owned())),
            Ok(Some(_)) => dialogs::enter_protected_file(window),
            Ok(None) => Ok(None),
            Err(reason) => Err(reason),
        }
    } else {
        dialogs::enter_protected_file(window)
    };
    match selection {
        Ok(Some(path)) if active_protected_receipt(window) == Some(mount) => {
            list_protected_history(window, mount, path, None, None);
        }
        Ok(Some(_)) => status(
            window,
            crate::window::home::tr(
                "The protected folder session ended.",
                "Terminó la sesión de la carpeta protegida.",
            ),
        ),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

fn list_protected_history(
    window: HWND,
    mount: OpenReceipt,
    path: String,
    before: Option<u64>,
    current: Option<u64>,
) {
    run_request(
        window,
        home::tr(
            "Finding earlier versions…",
            "Buscando versiones anteriores…",
        ),
        move || {
            let protected_history::Reply::History(page) = protected_history_request(
                mount,
                protected_history::Action::List {
                    path: &path,
                    before,
                },
            )?
            else {
                return Err(home::tr(
                    "The service returned an unexpected history reply.",
                    "El servicio devolvió una respuesta inesperada al consultar el historial.",
                ));
            };
            if current.is_some_and(|current| current != page.current) {
                return Err(home::tr(
                    "The folder changed. Open the file’s history again.",
                    "La carpeta cambió. Vuelve a abrir el historial del archivo.",
                ));
            }
            Ok(Completed::ProtectedHistory(mount, path, page))
        },
    );
}

fn show_protected_history(
    window: HWND,
    mount: OpenReceipt,
    path: String,
    page: protected_history::Page,
) {
    if active_protected_receipt(window) != Some(mount) {
        status(
            window,
            crate::window::home::tr(
                "The protected folder session ended.",
                "Terminó la sesión de la carpeta protegida.",
            ),
        );
        return;
    }
    if page.revisions.is_empty() && page.next_before.is_none() {
        // A status line is easy to miss after choosing a file; say it plainly.
        // SAFETY: The message box reads static terminated text during the call.
        unsafe {
            MessageBoxW(
                window,
                localized_wide!(
                    "This file has no earlier versions to restore yet.",
                    "Este archivo aún no tiene versiones anteriores para restaurar."
                ),
                localized_wide!(
                    "Mexasafe · No earlier versions",
                    "Mexasafe · Sin versiones anteriores"
                ),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        return;
    }
    let whole = path == protected_history::WHOLE_FOLDER;
    let mut choices: Vec<_> = page
        .revisions
        .iter()
        .zip(&page.saved_at)
        .map(|(revision, saved)| {
            match saved.and_then(|saved| dialogs::activity_time(saved.get())) {
                Some(saved) if whole => format!(
                    "{} {revision} · {} {saved} UTC",
                    home::tr("Checkpoint", "Versión"),
                    home::tr("Prepared", "Preparada")
                ),
                Some(saved) => format!(
                    "{} {saved} UTC ({} {revision})",
                    home::tr("Saved", "Guardado"),
                    home::tr("revision", "versión")
                ),
                None if whole => format!(
                    "{} {revision}",
                    home::tr("Folder checkpoint", "Versión de carpeta")
                ),
                None => format!(
                    "{} {revision}",
                    home::tr(
                        "Save time unavailable · revision",
                        "Sin fecha de guardado · versión"
                    )
                ),
            }
        })
        .collect();
    if page.next_before.is_some() {
        choices.push(home::tr("Older revisions…", "Versiones anteriores…").into());
    }
    let description = if whole {
        format!(
            "{} {}. {}",
            home::tr("Current folder revision", "Versión actual"),
            page.current,
            home::tr(
                "Close all files and Explorer windows for this folder. All files and subfolders will return to the selected checkpoint. Later saves stay in history. A separate folder restore grant and key approval are required.",
                "Cierra los archivos y ventanas de esta carpeta. Se restaurará todo su contenido. Los cambios posteriores seguirán en el historial. Se necesita permiso de restauración y tu llave."
            )
        )
    } else {
        format!(
            "{path}\n{} {}. {}",
            home::tr("Current revision", "Versión actual"),
            page.current,
            home::tr(
                "Close the file first. Choose an earlier save to restore.",
                "Cierra el archivo y elige una versión anterior para restaurarla."
            )
        )
    };
    let description: Vec<_> = description.encode_utf16().chain([0]).collect();
    let title = if whole {
        localized_wide!("Browse earlier folder versions", "Ver versiones de carpeta")
    } else {
        localized_wide!(
            "Restore an earlier version",
            "Restaurar una versión anterior"
        )
    };
    let selected = dialogs::choose_option(window, title, description.as_ptr(), &choices, None);
    match selected {
        Ok(Some(index)) if active_protected_receipt(window) == Some(mount) => {
            if let Some(&retained) = page.revisions.get(index) {
                if whole {
                    Checkpoint {
                        mount,
                        current: page.current,
                        retained,
                        directory: String::new(),
                        offset: 0,
                        search: None,
                    }
                    .browse(window);
                } else {
                    request_restore(window, mount, path, page.current, retained);
                }
            } else if let Some(before) = page.next_before {
                list_protected_history(window, mount, path, Some(before), Some(page.current));
            }
        }
        Ok(Some(_)) => status(
            window,
            crate::window::home::tr(
                "The protected folder session ended.",
                "Terminó la sesión de la carpeta protegida.",
            ),
        ),
        Ok(None) => {}
        Err(reason) => status(window, reason),
    }
}

struct Checkpoint {
    mount: OpenReceipt,
    current: u64,
    retained: u64,
    directory: String,
    offset: u32,
    search: Option<String>,
}

impl Checkpoint {
    fn browse(mut self, window: HWND) {
        run_request(
            window,
            home::tr("Reading folder history…", "Consultando el historial…"),
            move || {
                // Limit work per click, even in a very large directory.
                for step in 0..16 {
                    let reply = protected_history_request(
                        self.mount,
                        protected_history::Action::Browse {
                            directory: &self.directory,
                            retained: self.retained,
                            offset: self.offset,
                        },
                    )?;
                    let protected_history::Reply::Contents(page) = reply else {
                        return Err(crate::window::home::tr(
                            "The service could not read this checkpoint.",
                            "El servicio no pudo leer esta versión.",
                        ));
                    };
                    if page.current != self.current {
                        return Err(home::tr(
                            "The folder changed. Review its history again.",
                            "La carpeta cambió. Vuelve a consultar su historial.",
                        ));
                    }
                    if let Some(term) = &self.search {
                        let mut page = page;
                        let consumed = page.entries.len() as u32;
                        page.entries
                            .retain(|item| item.name.to_lowercase().contains(term));
                        self.offset = self.offset.saturating_add(consumed);
                        if page.entries.is_empty() && page.more && step < 15 {
                            continue;
                        }
                        return Ok(Completed::HistoryContents(self, page));
                    }
                    return Ok(Completed::HistoryContents(self, page));
                }
                Err(home::tr(
                    "Choose Search again to continue.",
                    "Elige Buscar de nuevo para continuar.",
                ))
            },
        );
    }

    fn show(mut self, window: HWND, page: protected_history::Contents) {
        if active_protected_receipt(window) != Some(self.mount) {
            status(
                window,
                crate::window::home::tr(
                    "The protected folder session ended.",
                    "Terminó la sesión de la carpeta protegida.",
                ),
            );
            return;
        }
        let mut options = Vec::new();
        for item in &page.entries {
            let kind = if item.directory {
                home::tr("Folder", "Carpeta")
            } else {
                home::tr("File", "Archivo")
            };
            let removed = if item.missing {
                home::tr(" · Missing now", " · Ya no existe")
            } else if item.changed {
                home::tr(" · Changed", " · Cambió")
            } else {
                home::tr(" · Unchanged", " · Sin cambios")
            };
            let date = item
                .saved_at
                .and_then(|time| dialogs::activity_time(time.get()))
                .map(|date| format!(" · {date} UTC"))
                .unwrap_or_default();
            options.push(format!("{kind} · {}{removed}{date}", item.name));
        }
        let multi = page
            .entries
            .iter()
            .any(|item| !item.directory && (item.missing || item.changed))
            .then_some(options.len());
        if multi.is_some() {
            options.push(
                home::tr(
                    "Select files on this page…",
                    "Seleccionar archivos de esta página…",
                )
                .into(),
            );
        }
        let search = options.len();
        options.push(
            if self.search.is_some() {
                home::tr("Show all names", "Mostrar todos los nombres")
            } else {
                home::tr("Search this folder…", "Buscar en esta carpeta…")
            }
            .into(),
        );
        let mut next = None;
        if page.more {
            next = Some(options.len());
            options.push(home::tr("Next page", "Siguiente página").into());
        }
        let mut previous = None;
        if self.offset != 0 && self.search.is_none() {
            previous = Some(options.len());
            options.push(home::tr("Previous page", "Página anterior").into());
        }
        let root = self.directory.is_empty();
        let copy = root.then_some(options.len());
        if root {
            options.push(
                home::tr(
                    "Recover as a separate protected copy…",
                    "Recuperar como copia protegida…",
                )
                .into(),
            );
        }
        options.push(
            if root {
                home::tr(
                    "Review restoring this entire folder…",
                    "Revisar restauración de toda la carpeta…",
                )
            } else {
                home::tr("Back to parent folder", "Subir una carpeta")
            }
            .into(),
        );
        let detail = format!(
            "{} {}   \\{}\n{}",
            home::tr("Checkpoint", "Versión"),
            self.retained,
            self.directory,
            home::tr(
                "Choose a folder to explore or a file to restore.",
                "Elige una carpeta para explorar o un archivo para restaurar."
            )
        );
        let detail: Vec<_> = detail.encode_utf16().chain([0]).collect();
        let index =
            match dialogs::choose_option(window, w!("Mexasafe"), detail.as_ptr(), &options, None) {
                Ok(Some(index)) if active_protected_receipt(window) == Some(self.mount) => index,
                Ok(_) => return,
                Err(message) => return status(window, message),
            };
        if Some(index) == multi {
            self.select_files(window, page);
            return;
        }
        if index == search {
            if self.search.is_none() {
                self.search = match dialogs::search_history(window) {
                    Ok(Some(term)) => Some(term.to_lowercase()),
                    Ok(None) => return,
                    Err(reason) => return status(window, reason),
                };
            } else {
                self.search = None;
            }
            self.offset = 0;
        } else if let Some(entry) = page.entries.get(index) {
            self.search = None;
            if !root {
                self.directory.push('\\');
            }
            self.directory.push_str(&entry.name);
            if !entry.directory {
                if !entry.changed && !entry.missing {
                    status(
                        window,
                        home::tr(
                            "This version is already current.",
                            "Esta versión ya es la actual.",
                        ),
                    );
                    return;
                }
                request_restore(
                    window,
                    self.mount,
                    self.directory,
                    self.current,
                    self.retained,
                );
                return;
            }
            self.offset = 0;
        } else if Some(index) == next {
            if self.search.is_none() {
                self.offset = self.offset.saturating_add(page.entries.len() as u32);
            }
        } else if Some(index) == previous {
            self.offset = self
                .offset
                .saturating_sub(protected_history::PAGE_LIMIT as u32);
        } else if Some(index) == copy {
            request_restore(
                window,
                self.mount,
                protected_history::COPY_FOLDER.to_owned(),
                self.current,
                self.retained,
            );
            return;
        } else if root {
            request_restore(
                window,
                self.mount,
                protected_history::WHOLE_FOLDER.to_owned(),
                self.current,
                self.retained,
            );
            return;
        } else {
            self.search = None;
            self.directory
                .truncate(self.directory.rfind('\\').unwrap_or(0));
            self.offset = 0;
        }
        self.browse(window);
    }

    fn select_files(self, window: HWND, page: protected_history::Contents) {
        let names: Vec<_> = page
            .entries
            .into_iter()
            .filter(|item| !item.directory && (item.missing || item.changed))
            .map(|item| {
                if self.directory.is_empty() {
                    item.name
                } else {
                    format!("{}\\{}", self.directory, item.name)
                }
            })
            .collect();
        let mut selected = vec![false; names.len()];
        loop {
            let mut choices: Vec<_> = names
                .iter()
                .zip(&selected)
                .map(|(name, checked)| format!("{}  {name}", if *checked { "[x]" } else { "[ ]" }))
                .collect();
            let total = selected.iter().filter(|item| **item).count();
            if total > 0 {
                choices.push(format!(
                    "{} ({total})",
                    home::tr("Review selected files", "Revisar selección")
                ));
            }
            let detail: Vec<_> = home::tr(
                "Choose a file to add or remove it. Approve each restore separately. If stopped, completed restores remain.",
                "Elige un archivo para agregarlo o quitarlo. Aprueba cada restauración por separado. Si paras, se conservan los cambios aprobados.")
                .encode_utf16().chain([0]).collect();
            let index = match dialogs::choose_option(
                window,
                w!("Mexasafe"),
                detail.as_ptr(),
                &choices,
                None,
            ) {
                Ok(Some(index)) if active_protected_receipt(window) == Some(self.mount) => index,
                Err(reason) => return status(window, reason),
                _ => return,
            };
            if index < selected.len() {
                selected[index] = !selected[index];
                continue;
            }
            let mut paths: std::collections::VecDeque<_> = names
                .into_iter()
                .zip(selected)
                .filter_map(|(name, keep)| keep.then_some(name))
                .collect();
            let Some(first) = paths.pop_front() else {
                return;
            };
            RESTORE_BATCH.with_borrow_mut(|batch| {
                *batch = Some(RestoreBatch {
                    mount: self.mount,
                    current: self.current,
                    retained: self.retained,
                    paths,
                    total,
                    completed: 0,
                })
            });
            request_restore(window, self.mount, first, self.current, self.retained);
            return;
        }
    }
}

struct RestoreBatch {
    mount: OpenReceipt,
    current: u64,
    retained: u64,
    paths: std::collections::VecDeque<String>,
    total: usize,
    completed: usize,
}

thread_local! {
    static RESTORE_BATCH: RefCell<Option<RestoreBatch>> = const { RefCell::new(None) };
}

struct RestorePreview {
    mount: OpenReceipt,
    path: String,
    current: u64,
    retained: u64,
    files: usize,
    missing: usize,
    changed: usize,
    partial: bool,
}

impl RestorePreview {
    fn read(mut self) -> Result<Completed, &'static str> {
        let started = Instant::now();
        let mut queue = vec![(String::new(), 0u32)];
        // Never hold the service mount for an unbounded tree walk. Each
        // page repeats the caller and live authority checks. Limit the preview
        // only, not the actual sealed-root operation.
        for _ in 0..256 {
            if started.elapsed() >= Duration::from_secs(10) {
                break;
            }
            let Some((parent, offset)) = queue.pop() else {
                break;
            };
            let reply = protected_history_request(
                self.mount,
                protected_history::Action::Browse {
                    directory: &parent,
                    retained: self.retained,
                    offset,
                },
            )?;
            let protected_history::Reply::Contents(page) = reply else {
                return Err(home::tr(
                    "Cannot preview this checkpoint.",
                    "No se puede revisar esta versión.",
                ));
            };
            if page.current != self.current {
                return Err(home::tr(
                    "The folder changed. Review its history again.",
                    "La carpeta cambió. Vuelve a consultar su historial.",
                ));
            }
            if page.more {
                queue.push((parent.clone(), offset + page.entries.len() as u32));
            }
            for entry in page.entries {
                if entry.directory {
                    let child = if parent.is_empty() {
                        entry.name
                    } else {
                        format!("{parent}\\{}", entry.name)
                    };
                    if child.len() > protected_history::MAX_HISTORY_PATH {
                        self.partial = true;
                    } else {
                        queue.push((child, 0));
                    }
                } else {
                    self.files += 1;
                    self.missing += usize::from(entry.missing);
                    self.changed += usize::from(entry.changed);
                }
            }
        }
        self.partial |= !queue.is_empty();
        Ok(Completed::RestorePreview(self))
    }

    fn review(self, window: HWND) {
        if active_protected_receipt(window) != Some(self.mount) {
            return;
        }
        let copy = self.path == protected_history::COPY_FOLDER;
        let title = if copy {
            home::tr(
                "Create a protected copy of checkpoint",
                "Crear una copia protegida de la versión",
            )
        } else {
            home::tr(
                "Restore the entire folder to checkpoint",
                "Restaurar toda la carpeta a la versión",
            )
        };
        let effect = if copy {
            home::tr(
                "A new protected folder will contain all files from this checkpoint. The originals stay in place.",
                "Una nueva carpeta protegida contendrá todos los archivos de esta versión. Los originales se conservan.",
            )
        } else {
            home::tr(
                "Files added later will disappear from the current folder. Later revisions stay in history. Close files and folder windows first.",
                "Los archivos agregados después desaparecerán de la carpeta actual. Las versiones posteriores seguirán en el historial. Cierra archivos y ventanas primero.",
            )
        };
        let coverage = if self.partial {
            home::tr(
                "Partial counts only. The operation covers the entire folder.",
                "Recuento parcial. La operación abarca toda la carpeta.",
            )
        } else {
            ""
        };
        let warning = format!(
            "{title} {}?\n\n{}   {}\n{}   {}\n{}   {}\n{coverage}\n\n{effect}",
            self.retained,
            home::tr("Files in checkpoint", "Archivos en la versión"),
            self.files,
            home::tr("Changed since", "Modificados desde entonces"),
            self.changed,
            home::tr("Missing now", "Ausentes ahora"),
            self.missing
        );
        let text: Vec<_> = warning.encode_utf16().chain([0]).collect();
        // SAFETY: the dialog borrows the text and owner until it returns.
        if unsafe {
            MessageBoxW(
                window,
                text.as_ptr(),
                w!("Mexasafe"),
                MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2,
            )
        } == IDYES
        {
            submit_reviewed_restore(window, self.mount, self.path, self.current, self.retained);
        }
    }
}

fn request_restore(window: HWND, mount: OpenReceipt, path: String, current: u64, retained: u64) {
    if matches!(
        path.as_str(),
        protected_history::WHOLE_FOLDER | protected_history::COPY_FOLDER
    ) {
        let preview = RestorePreview {
            mount,
            path,
            current,
            retained,
            files: 0,
            missing: 0,
            changed: 0,
            partial: false,
        };
        run_request(
            window,
            home::tr("Comparing folder versions…", "Comparando versiones…"),
            move || preview.read(),
        );
    } else {
        submit_reviewed_restore(window, mount, path, current, retained);
    }
}

fn submit_reviewed_restore(
    window: HWND,
    mount: OpenReceipt,
    path: String,
    current: u64,
    retained: u64,
) {
    if active_protected_receipt(window) != Some(mount) || REQUEST.with_borrow(Option::is_some) {
        RESTORE_BATCH.with_borrow_mut(Option::take);
        status(
            window,
            home::tr(
                "Restore stopped. Review the folder again.",
                "Restauración detenida. Revisa la carpeta de nuevo.",
            ),
        );
        return;
    }
    run_request(
        window,
        home::tr(
            "Requesting security key approval…",
            "Solicitando aprobación con tu llave…",
        ),
        move || {
            let result = protected_restore_reply(
                mount,
                protected_history::Action::Restore {
                    path: &path,
                    current,
                    retained,
                },
            );
            Ok(Completed::ProtectedRestore(mount, None, result))
        },
    );
    if REQUEST.with_borrow(Option::is_none) {
        RESTORE_BATCH.with_borrow_mut(Option::take);
    }
}

fn protected_restore_reply(
    mount: OpenReceipt,
    action: protected_history::Action<'_>,
) -> Result<vault_protocol::broker::restore::State, &'static str> {
    match protected_history_request(mount, action)? {
        protected_history::Reply::Restore(state) => Ok(state),
        _ => Err(home::tr(
            "The service returned an unexpected restore reply.",
            "El servicio devolvió una respuesta inesperada al restaurar.",
        )),
    }
}

fn show_protected_restore(
    window: HWND,
    mount: OpenReceipt,
    ticket: Option<RequestId>,
    result: Result<vault_protocol::broker::restore::State, &'static str>,
) {
    use vault_protocol::broker::restore::State;
    if !matches!(result, Ok(State::Pending(_)))
        && let Some(mut batch) = RESTORE_BATCH.with_borrow_mut(Option::take)
        && batch.mount == mount
    {
        // Each successful publication advances exactly one revision. Never
        // refresh the expected head between approvals to bypass a stale review.
        let committed = matches!(result, Ok(State::Committed(_)));
        if committed {
            batch.completed += 1;
        }
        if committed
            && active_protected_receipt(window) == Some(mount)
            && let Some(current) = batch.current.checked_add(1)
            && let Some(path) = batch.paths.pop_front()
        {
            batch.current = current;
            let retained = batch.retained;
            RESTORE_BATCH.with_borrow_mut(|state| *state = Some(batch));
            unsafe { KillTimer(window, RESTORE_TIMER) };
            PROTECTED_RESTORE_TICKET.set(None);
            request_restore(window, mount, path, current, retained);
            return;
        }
        unsafe { KillTimer(window, RESTORE_TIMER) };
        if result.is_ok() {
            PROTECTED_RESTORE_TICKET.set(None);
        }
        let note = if batch.completed == batch.total {
            ""
        } else {
            home::tr(
                "Stopped. Check the folder and history before retrying.",
                "Se detuvo. Verifica la carpeta y el historial antes de reintentar.",
            )
        };
        status(
            window,
            &format!(
                "{} {}/{}. {note}",
                home::tr("Restored", "Restaurados"),
                batch.completed,
                batch.total
            ),
        );
        return;
    }
    let message = match result {
        Ok(State::Pending(ticket)) => {
            PROTECTED_RESTORE_TICKET.set(Some((mount, ticket)));
            // SAFETY: one timer per window, polling only the existing receipt.
            unsafe { SetTimer(window, RESTORE_TIMER, 2000, None) };
            home::tr(
                "Review the request, then touch your security key.",
                "Revisa la solicitud y toca tu llave de seguridad.",
            )
        }
        Ok(State::Committed(_)) => home::tr(
            "Restored. Reopen the folder to see your files.",
            "Restauración completa. Vuelve a abrir la carpeta.",
        ),
        Ok(State::Declined) => home::tr(
            "Restore approval ended.",
            "Finalizó la aprobación de restauración.",
        ),
        Ok(State::Failed) => home::tr(
            "Could not restore. Close open files and folder windows, then review the history and your permissions.",
            "No se pudo restaurar. Cierra los archivos y ventanas de la carpeta. Revisa el historial y tus permisos.",
        ),
        Ok(State::Unconfirmed) => home::tr(
            "Check the folder and its history before trying again.",
            "Revisa la carpeta y su historial antes de volver a intentarlo.",
        ),
        Err(reason) => {
            // SAFETY: stop polling on a transport error. A manual status check remains available.
            unsafe { KillTimer(window, RESTORE_TIMER) };
            if ticket.is_some() && active_protected_receipt(window) != Some(mount) {
                PROTECTED_RESTORE_TICKET.set(None);
            }
            status(window, reason);
            return;
        }
    };
    if !matches!(result, Ok(State::Pending(_))) {
        // SAFETY: stop polling immediately at a terminal outcome.
        unsafe { KillTimer(window, RESTORE_TIMER) };
        PROTECTED_RESTORE_TICKET.set(None);
    }
    status(window, message);
}

fn stop_protecting_folder(window: HWND) {
    use protected_release::Target;
    let (target, ticket) = if let Some((target, ticket)) = PROTECTED_RELEASE_TICKET.get() {
        (target, Some(ticket))
    } else if let Some(mount) = active_protected_receipt(window) {
        (Target::Mounted(mount), None)
    } else {
        if dashboard_session_state(window)
            != Some(vault_protocol::broker::protected_session::State::Locked)
        {
            return;
        }
        let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
            return;
        };
        let folders: Vec<_> = DASHBOARD_POLICY.with_borrow(|rows| {
            rows.iter()
                .filter_map(|row| match row {
                    protected_policy::Row::Folder { collection, path } => {
                        Some((*collection, path.clone()))
                    }
                    _ => None,
                })
                .collect()
        });
        let paths: Vec<_> = folders.iter().map(|(_, path)| path.clone()).collect();
        let chosen = dialogs::choose_option(
            window,
            localized_wide!("Unlock the folder first", "Primero desbloquea la carpeta"),
            localized_wide!(
                "To stop protecting a folder, cancel, select Unlock, then select Stop protecting a folder again. To finish a return that was interrupted, choose its folder below.",
                "Para quitar la protección, cancela, selecciona Desbloquear y vuelve a elegir Dejar de proteger una carpeta. Para terminar una devolución interrumpida, elige la carpeta a continuación."
            ),
            &paths,
            None,
        );
        match chosen {
            Ok(Some(index)) if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) => (
                Target::Published {
                    vault,
                    collection: folders[index].0,
                },
                None,
            ),
            Err(reason) => {
                status(window, reason);
                return;
            }
            _ => return,
        }
    };
    run_request(
        window,
        home::tr("Checking the folder…", "Revisando la carpeta…"),
        move || {
            use vault_protocol::{broker::Refusal, windows::BrokerOpenError};
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| {
                home::tr(
                    "Could not create a request ID.",
                    "No se pudo crear el identificador de la solicitud.",
                )
            })?;
            let id = RequestId(id);
            let request = protected_release::Request {
                target,
                status: ticket,
            };
            let state = match vault_protocol::windows::request_machine_protected_release(
                id,
                request,
                Instant::now() + Duration::from_secs(30),
            ) {
                Ok(Ok(state)) => state,
                Ok(Err(Refusal::Denied)) if ticket.is_some() => protected_release::State::Published,
                Ok(Err(Refusal::Denied)) => {
                    return Err(home::tr(
                        "The service refused the folder return request.",
                        "El servicio rechazó la solicitud para devolver la carpeta.",
                    ));
                }
                Ok(Err(Refusal::Unavailable)) => {
                    return Err(home::tr(
                        "The folder is busy or its original volume is unavailable. Close files in the folder before retrying.",
                        "La carpeta está en uso o la unidad original no está disponible. Cierra los archivos de la carpeta antes de volver a intentarlo.",
                    ));
                }
                Err(BrokerOpenError::Unconfirmed(_)) => {
                    protected_release::State::Pending(ticket.unwrap_or(id))
                }
                Err(_) => return Err("Could not reach the installed Mexasafe service."),
            };
            Ok(Completed::ProtectedRelease(target, state))
        },
    );
}

fn open_vault_backup(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(
            window,
            home::tr(
                "Choose a local vault before starting a backup.",
                "Elige una bóveda local para crear un respaldo.",
            ),
        );
        return;
    };
    let ticket = match PROTECTED_BACKUP_TICKET.get() {
        Some((owner, _)) if owner != vault => {
            status(
                window,
                home::tr(
                    "A backup is pending for another vault. Return to that vault to check it.",
                    "Hay un respaldo pendiente en otra bóveda. Vuelve a esa bóveda para revisarlo.",
                ),
            );
            return;
        }
        Some((_, ticket)) => Some(ticket),
        None => None,
    };
    if ticket.is_none()
        && dashboard_session_state(window)
            != Some(vault_protocol::broker::protected_session::State::Locked)
    {
        status(
            window,
            home::tr(
                "Lock the vault before starting a backup.",
                "Bloquea la bóveda para crear un respaldo.",
            ),
        );
        return;
    }
    if ticket.is_none() {
        run_request(
            window,
            home::tr(
                "Checking the backup destination…",
                "Revisando dónde guardar los respaldos…",
            ),
            move || {
                use vault_protocol::broker::Refusal;
                let mut id = [0; 16];
                getrandom::fill(&mut id).map_err(|_| {
                    home::tr(
                        "Could not create a request ID.",
                        "No se pudo crear el identificador de la solicitud.",
                    )
                })?;
                match vault_protocol::windows::request_machine_backup_destination(
                    RequestId(id),
                    vault,
                    Instant::now() + Duration::from_secs(5),
                ) {
                    Ok(Ok(destination)) => Ok(Completed::BackupDestination(vault, destination)),
                    Ok(Err(Refusal::Denied)) => Err(home::tr(
                        "The service refused the backup request.",
                        "El servicio rechazó la solicitud de respaldo.",
                    )),
                    Ok(Err(Refusal::Unavailable)) => Err(
                        "The backup destination could not be read. Ask your administrator to check the backup configuration.",
                    ),
                    Err(_) => Err("Could not reach the installed Mexasafe service."),
                }
            },
        );
        return;
    }
    start_vault_backup(window, vault, ticket);
}

fn start_vault_backup(window: HWND, vault: VaultId, ticket: Option<RequestId>) {
    run_request(
        window,
        home::tr(
            "Contacting the backup service…",
            "Contactando al servicio de respaldo…",
        ),
        move || {
            use vault_protocol::{
                broker::{Refusal, restore::State},
                windows::BrokerOpenError,
            };
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| {
                home::tr(
                    "Could not create a request ID.",
                    "No se pudo crear el identificador de la solicitud.",
                )
            })?;
            let id = RequestId(id);
            let request = protected_backup::Request {
                vault,
                status: ticket,
            };
            let state = match vault_protocol::windows::request_machine_protected_backup(
                id,
                request,
                Instant::now() + Duration::from_secs(5),
            ) {
                Ok(Ok(state)) => state,
                Ok(Err(Refusal::Denied)) if ticket.is_some() => State::Unconfirmed,
                Ok(Err(Refusal::Denied)) => {
                    return Err(home::tr(
                        "The service refused the backup request.",
                        "El servicio rechazó la solicitud de respaldo.",
                    ));
                }
                Ok(Err(Refusal::Unavailable)) => {
                    return Err(home::tr(
                        "Lock the vault and wait for pending vault operations before starting a backup.",
                        "Bloquea la bóveda y espera a que terminen las operaciones pendientes antes de iniciar el respaldo.",
                    ));
                }
                Err(BrokerOpenError::Unconfirmed(_)) => State::Pending(ticket.unwrap_or(id)),
                Err(_) => return Err("Could not reach the installed Mexasafe service."),
            };
            Ok(Completed::ProtectedBackup(vault, state))
        },
    );
}

fn dashboard_visible() -> bool {
    DASHBOARD_VIEW.with_borrow(Option::is_some)
}

fn show_dashboard(window: HWND) {
    close_locked_page(window);
    let mut hidden = Vec::new();
    // SAFETY: Visibility changes affect only children of this launcher.
    unsafe {
        let toggle = GetDlgItem(window, i32::from(DASHBOARD_MORE));
        let mut child = GetWindow(window, GW_CHILD);
        while !child.is_null() {
            if child != toggle && IsWindowVisible(child) != 0 {
                ShowWindow(child, SW_HIDE);
                hidden.push(child);
            }
            child = GetWindow(child, GW_HWNDNEXT);
        }
        for id in DASHBOARD_CONTROLS
            .into_iter()
            .chain([DASHBOARD_STATUS, DASHBOARD_MORE])
        {
            ShowWindow(GetDlgItem(window, i32::from(id)), SW_SHOWNA);
        }
        SetWindowPos(
            toggle,
            null_mut(),
            460,
            382,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    DASHBOARD_VIEW.with(|view| view.replace(Some(hidden)));
    home::start(window);
    // SAFETY: the timer is attached to this window's UI thread.
    unsafe { SetTimer(window, DASHBOARD_SESSION_TIMER, 500, None) };
    poll_dashboard_session(window);
    update_dashboard_controls(window);
    // A monthly check of a backup with the recovery drive (ADR 0817).
    if read_id(window, VAULT_FIELD)
        .map(VaultId)
        .is_some_and(backup_copies::check_due)
    {
        status(
            window,
            home::tr(
                "Connect your recovery drive. Choose Backup options, then Check newest backup.",
                "Conecta la unidad de recuperación. En Opciones de respaldo, verifica el último respaldo.",
            ),
        );
    }
    appearance::invalidate(window);
}

fn toggle_dashboard(window: HWND) {
    if REQUEST.with_borrow(Option::is_some) || SERVICE_PAGE.with_borrow(Option::is_some) {
        return;
    }
    if let Some(hidden) = DASHBOARD_VIEW.with(|view| view.take()) {
        appearance::invalidate(window);
        DASHBOARD_SESSION.with_borrow_mut(|session| *session = Default::default());
        // SAFETY: The saved handles are children of the live launcher.
        unsafe {
            // The session timer keeps running so Lock now here follows the vault state.
            for id in DASHBOARD_CONTROLS.into_iter().chain([DASHBOARD_STATUS]) {
                ShowWindow(GetDlgItem(window, i32::from(id)), SW_HIDE);
            }
            for child in hidden {
                ShowWindow(child, SW_SHOWNA);
            }
            SetWindowPos(
                GetDlgItem(window, i32::from(DASHBOARD_MORE)),
                null_mut(),
                // Beside the title: the bottom right holds the open-status buttons.
                340,
                25,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        set_label(window, DASHBOARD_MORE, home::tr("Home", "Inicio"));
        set_controls(window, true);
        if BROWSE.with_borrow(Option::is_none) {
            if KEY_API_UNAVAILABLE.get() {
                home::show_compatibility_status(window);
            } else if read_id(window, VAULT_FIELD).is_none() {
                status(
                    window,
                    home::tr(
                        "Select Choose vault to see the vaults assigned to your account.",
                        "Selecciona Elegir bóveda para ver las bóvedas asignadas a tu cuenta.",
                    ),
                );
            } else {
                status(
                    window,
                    home::tr(
                        "Choose Unlock files… to list this vault's files.",
                        "Elige Abrir archivos… para ver la lista de archivos de la bóveda.",
                    ),
                );
            }
        }
        appearance::invalidate(window);
    } else {
        show_dashboard(window);
        load_dashboard_policy(window);
    }
}

fn load_dashboard_policy(window: HWND) {
    let selected = read_id(window, VAULT_FIELD).map(VaultId);
    if let Some(vault) = selected {
        DASHBOARD_SESSION.with_borrow_mut(|session| session.refresh(vault));
    }
    home::set_features(window, protected_policy::Features::default());
    DASHBOARD_POLICY.with_borrow_mut(Vec::clear);
    set_label(window, DASHBOARD_FOLDERS, "");
    set_label(window, DASHBOARD_PROGRAMS, "");
    run_request(
        window,
        home::tr(
            "Reading protected folder policy…",
            "Consultando las carpetas protegidas…",
        ),
        move || {
            let vault = if let Some(vault) = selected {
                vault
            } else {
                let page = vault_cli::request_local_vaults(None)?;
                match page.entries.as_slice() {
                    [entry] if !page.more => VaultId(entry.id),
                    [] => {
                        return Err(
                            "No local vault is assigned to this Windows account. On a new installation, use Recovery options to set up recovery.",
                        );
                    }
                    _ => return Err("Choose a vault from More to see its protected folders."),
                }
            };
            let mut rows = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(8);
            for index in 0..=u32::MAX {
                let mut id = [0; 16];
                getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
                let row = vault_protocol::windows::request_machine_protected_policy(
                    RequestId(id),
                    protected_policy::Request { vault, index },
                    deadline,
                )
                .map_err(|_| "Could not read policy from the installed service.")?;
                let row = match row {
                    Ok(row) => row,
                    // A new installation refuses policy until the user enrolls a key.
                    Err(vault_protocol::broker::Refusal::Denied) => {
                        return Ok(Completed::EnrollmentNeeded(vault));
                    }
                    Err(vault_protocol::broker::Refusal::Unavailable) => {
                        return Err("The service could not provide protected folder policy.");
                    }
                };
                match row {
                    Some(protected_policy::Row::Features(_)) => return Err("Invalid policy list."),
                    Some(row) => rows.push(row),
                    None => {
                        if getrandom::fill(&mut id).is_ok()
                            && let Ok(Ok(Some(protected_policy::Row::Features(features)))) =
                                vault_protocol::windows::request_machine_protected_policy(
                                    RequestId(id),
                                    protected_policy::Request {
                                        vault,
                                        index: protected_policy::FEATURES_INDEX,
                                    },
                                    deadline,
                                )
                        {
                            rows.push(protected_policy::Row::Features(features));
                        }
                        // Activity is advisory here: a failed read only skips Recovery complete.
                        let restored = request_vault_activity(vault)
                            .ok()
                            .and_then(|entries| recovery::pending_restore(&entries));
                        let setup = home::SetupState {
                            uncreated: rows
                                .iter()
                                .filter_map(|row| match row {
                                    protected_policy::Row::Folder { collection, .. } => {
                                        Some(*collection)
                                    }
                                    _ => None,
                                })
                                .filter(|&id| uncreated(vault, id))
                                .collect(),
                            key_unwatched: association_requests::monitoring(vault) == Ok(false),
                        };
                        return Ok(Completed::DashboardPolicy(vault, rows, restored, setup));
                    }
                }
            }
            Err("The service returned an incomplete policy list.")
        },
    );
}

/// "Microsoft Excel" instead of its file name, for lists in running text.
fn short_program_name(path: &str) -> String {
    let file = path.rsplit('\\').next().unwrap_or(path);
    program_info(path, "FileDescription").unwrap_or_else(|| file.to_owned())
}

/// Name the program before its folder:
/// "Microsoft Excel (EXCEL.EXE) — C:\Program Files\…". The description comes
/// from the file's version resource and is display text only; launch
/// admission checks the program's signer.
fn program_label(path: &str) -> String {
    let named = |name: &str| match program_info(path, "FileDescription") {
        Some(description) if !description.eq_ignore_ascii_case(name) => {
            format!("{description} ({name})")
        }
        _ => name.to_owned(),
    };
    match path.rsplit_once('\\') {
        Some((folder, name)) => match program_info(path, "CompanyName") {
            Some(company) => format!("{} · {company} — {folder}", named(name)),
            None => format!("{} — {folder}", named(name)),
        },
        None => named(path),
    }
}

fn program_info(path: &str, field: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: Each call gets a terminated path or query and a buffer sized by
    // GetFileVersionInfoSizeW; VerQueryValueW points into `data`, which is
    // read before it drops.
    unsafe {
        let size = GetFileVersionInfoSizeW(wide.as_ptr(), null_mut());
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(wide.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let mut pointer = null_mut();
        let mut length = 0;
        let query: Vec<u16> = "\\VarFileInfo\\Translation"
            .encode_utf16()
            .chain([0])
            .collect();
        if VerQueryValueW(
            data.as_ptr().cast(),
            query.as_ptr(),
            &mut pointer,
            &mut length,
        ) == 0
            || length < 4
        {
            return None;
        }
        let language = *pointer.cast::<u16>();
        let page = *pointer.cast::<u16>().add(1);
        let query: Vec<u16> = format!("\\StringFileInfo\\{language:04x}{page:04x}\\{field}")
            .encode_utf16()
            .chain([0])
            .collect();
        if VerQueryValueW(
            data.as_ptr().cast(),
            query.as_ptr(),
            &mut pointer,
            &mut length,
        ) == 0
            || length == 0
        {
            return None;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(
            pointer.cast::<u16>(),
            length as usize,
        ));
        let text = text.trim_end_matches('\0').trim();
        (!text.is_empty()).then(|| text.to_owned())
    }
}

#[cfg(test)]
#[test]
fn program_label_names_the_program_first() {
    assert_eq!(
        program_label(r"C:\Missing\EXCEL.EXE"),
        r"EXCEL.EXE — C:\Missing"
    );
    assert_eq!(program_label("EXCEL.EXE"), "EXCEL.EXE");
}

fn show_dashboard_policy(
    window: HWND,
    vault: VaultId,
    rows: Vec<protected_policy::Row>,
    setup: home::SetupState,
) {
    if !dashboard_visible() || read_id(window, VAULT_FIELD).is_some_and(|id| id != vault.0) {
        return;
    }
    set_label(
        window,
        VAULT_FIELD,
        &format!("{:032x}", u128::from_be_bytes(vault.0)),
    );
    let mut folders = Vec::new();
    let mut programs = Vec::new();
    for row in &rows {
        match row {
            protected_policy::Row::Folder { path, .. } => folders.push(path.as_str()),
            // Manage programs shows the signer; the summary names the program.
            protected_policy::Row::Program { path, .. } => programs.push(program_label(path)),
            protected_policy::Row::Features(features) => home::set_features(window, *features),
        }
    }
    if folders.is_empty() {
        set_list(
            window,
            DASHBOARD_FOLDERS,
            home::tr(
                "No protected folders are assigned.",
                "No hay carpetas protegidas asignadas.",
            ),
        );
    } else {
        set_list(window, DASHBOARD_FOLDERS, &folders.join("\r\n"));
    }
    if programs.is_empty() {
        set_list(
            window,
            DASHBOARD_PROGRAMS,
            home::tr("No programs are allowed.", "No hay programas permitidos."),
        );
    } else {
        set_list(window, DASHBOARD_PROGRAMS, &programs.join("\r\n"));
    }
    DASHBOARD_POLICY.with(|policy| policy.replace(rows));
    // Filling in the vault field above clears what an earlier vault left.
    SETUP_STATE.set(setup);
    home::refresh(window);
    DASHBOARD_SESSION.with_borrow_mut(|session| session.refresh(vault));
    update_dashboard_controls(window);
    status(window, "");
    home::offer_replacement(window);
}

fn folder_path(collection: [u8; 16]) -> Option<String> {
    DASHBOARD_POLICY.with_borrow(|policy| {
        policy.iter().find_map(|row| match row {
            protected_policy::Row::Folder {
                collection: current,
                path,
            } if *current == collection => Some(path.clone()),
            _ => None,
        })
    })
}

fn open_protected_folder(window: HWND, collection: [u8; 16]) {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let Some(path) = folder_path(collection) else {
        return;
    };
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: The terminated path outlives the call; File Explorer opens the folder.
    let result = unsafe {
        ShellExecuteW(
            window,
            w!("open"),
            wide.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW reports success with a value above 32.
    let opened = result as usize > 32;
    if !opened {
        status(
            window,
            crate::window::home::tr(
                "File Explorer could not open the folder.",
                "El Explorador no pudo abrir la carpeta.",
            ),
        );
    }
}

/// Whether a folder has no vault copy yet. A failed read counts as no.
// ponytail: about a third of a second per folder on each policy load; ask for
// all folders in one request if vaults get many of them.
fn uncreated(vault: VaultId, collection: [u8; 16]) -> bool {
    inspect_state(Kind::DedicatedRoot, vault, collection) == Ok(import::State::NoSetupRecord)
        && inspect_state(Kind::Document, vault, collection) == Ok(import::State::NoSetupRecord)
}

/// Unlock `only`, or let the user choose when there are several folders.
fn unlock_dashboard_folder(window: HWND, only: Option<[u8; 16]>) {
    use vault_protocol::broker::protected_session::State;
    match dashboard_session_state(window) {
        Some(State::Locked) => (),
        Some(State::Locking) => {
            status(
                window,
                crate::window::home::tr(
                    "The protected folder is still locking.",
                    "Se está bloqueando la carpeta protegida.",
                ),
            );
            return;
        }
        // While unlocked the same button reads Open folder.
        Some(State::Unlocked { collection }) => return open_protected_folder(window, collection),
        _ => return,
    }
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    KEY_REMOVED.set(false);
    LOCK_CLOSING.set(false);
    set_label(window, LOCK_STATUS_LABEL, "");
    let folders: Vec<_> = DASHBOARD_POLICY.with_borrow(|policy| {
        policy
            .iter()
            .filter_map(|row| match row {
                protected_policy::Row::Folder { collection, path }
                    if only.is_none_or(|only| only == *collection) =>
                {
                    Some((*collection, path.clone()))
                }
                _ => None,
            })
            .collect()
    });
    let collection = match folders.as_slice() {
        [] => return,
        [(collection, _)] => *collection,
        _ => {
            let paths: Vec<_> = folders.iter().map(|(_, path)| path.clone()).collect();
            match dialogs::choose_option(
                window,
                localized_wide!(
                    "Unlock a protected folder",
                    "Desbloquear una carpeta protegida"
                ),
                localized_wide!("Choose a folder.", "Elige una carpeta."),
                &paths,
                None,
            ) {
                Ok(Some(index)) => folders[index].0,
                Ok(None) => return,
                Err(reason) => {
                    status(window, reason);
                    return;
                }
            }
        }
    };
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
        return;
    }
    run_request(
        window,
        home::tr(
            "Requesting security key approval…",
            "Solicitando aprobación con tu llave…",
        ),
        move || {
            // An added folder has no sealed root until Initialize creates it,
            // and the service then ends the unlock without a reason.
            if uncreated(vault, collection) {
                return Err(FOLDER_NOT_INITIALIZED);
            }
            Ok(Completed::Open {
                receipt: vault_cli::unlock_protected_folder(vault, collection)?,
                subject: OpenSubject::ProtectedFolder(vault),
            })
        },
    );
}

fn edit_dashboard_policy(window: HWND, programs: bool) {
    if let Some((vault, ticket)) = DASHBOARD_EDIT_TICKET.get() {
        if read_id(window, VAULT_FIELD) != Some(vault.0) {
            status(
                window,
                home::tr(
                    "Return to the original vault to finish the pending change.",
                    "Vuelve a la bóveda original para terminar el cambio pendiente.",
                ),
            );
            return;
        }
        run_request(
            window,
            home::tr(
                "Checking policy change status…",
                "Consultando el cambio de permisos…",
            ),
            move || {
                let outcome = exchange_dashboard_edit(vault, None, Some(ticket))?;
                Ok(Completed::DashboardPolicyEdit(vault, outcome))
            },
        );
        return;
    }
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    const ADD: i32 = 2600;
    const REMOVE: i32 = 2601;
    const INITIALIZE: i32 = 2602;
    let (title, heading, add, remove) = if programs {
        (
            localized_wide!(
                "Mexasafe · Allowed programs",
                "Mexasafe · Programas permitidos"
            ),
            localized_wide!("Allowed programs", "Programas permitidos"),
            localized_wide!("Add a program…", "Agregar un programa…"),
            localized_wide!(
                "Remove an allowed program…",
                "Quitar un programa permitido…"
            ),
        )
    } else {
        (
            localized_wide!(
                "Mexasafe · Protected folders",
                "Mexasafe · Carpetas protegidas"
            ),
            localized_wide!("Protected folders", "Carpetas protegidas"),
            localized_wide!("Add a protected folder…", "Agregar una carpeta protegida…"),
            localized_wide!(
                "Remove an empty protected folder…",
                "Quitar una carpeta protegida vacía…"
            ),
        )
    };
    let mut buttons = vec![
        dialogs::task_button(ADD, add),
        dialogs::task_button(REMOVE, remove),
    ];
    if !programs {
        // Adding a folder continues into setup; this resumes one that stopped.
        buttons.push(dialogs::task_button(
            INITIALIZE,
            localized_wide!(
                "Finish setting up a folder…",
                "Terminar de configurar una carpeta…"
            ),
        ));
    }
    let choice = match dialogs::action_cards(
        window,
        title,
        heading,
        home::tr(
            "Changes need approval with your security key. Open protected files close first.",
            "Los cambios requieren aprobación con tu llave. Primero se cerrarán los archivos protegidos.",
        ),
        &buttons,
    ) {
        Ok(choice) => choice,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    let row = match choice {
        ADD if programs => dialogs::select_allowed_program(window).map(|value| {
            value.map(|(path, signer)| protected_policy::Row::Program { path, signer })
        }),
        ADD => dialogs::select_folder_to_protect(window).map(|value| {
            value.map(|path| protected_policy::Row::Folder {
                path,
                collection: [0; 16],
            })
        }),
        REMOVE | INITIALIZE => pick_dashboard_policy_row(window, programs),
        _ => return,
    };
    let row = match row {
        Ok(Some(row)) if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) => row,
        Ok(_) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if choice == INITIALIZE {
        if let protected_policy::Row::Folder { collection, .. } = row {
            check_dedicated_setup(window, first_import::Scope { vault, collection }, true);
        }
        return;
    }
    if let protected_policy::Row::Folder { path, .. } = &row
        && choice == ADD
    {
        FOLDER_TO_SET_UP.with_borrow_mut(|folder| *folder = Some(path.clone()));
    }
    run_request(
        window,
        home::tr(
            "Requesting approval for the policy change…",
            "Solicitando aprobación del cambio de permisos…",
        ),
        move || {
            use protected_policy::{Edit, Row};
            let remove = choice == REMOVE;
            let edit = match &row {
                Row::Folder { path, collection } if remove => Edit::RemoveFolder {
                    path,
                    collection: *collection,
                },
                Row::Folder { path, .. } => Edit::AddFolder { path },
                Row::Program { path, signer } if remove => Edit::RemoveProgram {
                    path,
                    signer: *signer,
                },
                Row::Program { path, signer } => Edit::AddProgram {
                    path,
                    signer: *signer,
                },
                Row::Features(_) => return Err("Select a folder or program."),
            };
            let outcome = exchange_dashboard_edit(vault, Some(edit), None)?;
            Ok(Completed::DashboardPolicyEdit(vault, outcome))
        },
    );
}

fn pick_dashboard_policy_row(
    window: HWND,
    programs: bool,
) -> Result<Option<protected_policy::Row>, &'static str> {
    use protected_policy::Row;
    let mut rows: Vec<_> = DASHBOARD_POLICY.with_borrow(|policy| {
        policy
            .iter()
            .filter_map(|row| match row {
                Row::Program { path, signer } if programs => Some(Row::Program {
                    path: path.clone(),
                    signer: *signer,
                }),
                Row::Folder { path, collection } if !programs => Some(Row::Folder {
                    path: path.clone(),
                    collection: *collection,
                }),
                _ => None,
            })
            .collect()
    });
    if rows.is_empty() {
        return Err("There are no matching policy entries.");
    }
    let labels: Vec<_> = rows
        .iter()
        .map(|row| match row {
            Row::Program { path, .. } | Row::Folder { path, .. } => path.clone(),
            Row::Features(_) => unreachable!("only paths are selected above"),
        })
        .collect();
    let selected = dialogs::choose_option(
        window,
        localized_wide!("Choose a policy entry", "Elige una entrada"),
        localized_wide!("Select the exact path.", "Elige la ruta exacta."),
        &labels,
        None,
    )?;
    Ok(selected.map(|index| rows.remove(index)))
}

fn exchange_dashboard_edit(
    vault: VaultId,
    edit: Option<protected_policy::Edit<'_>>,
    ticket: Option<RequestId>,
) -> Result<vault_protocol::broker::restore::State, &'static str> {
    use protected_policy::EditAction;
    use vault_protocol::{broker::restore::State, windows::BrokerOpenError};
    let action = match (edit, ticket) {
        (Some(edit), None) => EditAction::Start(edit),
        (None, Some(ticket)) => EditAction::Status(ticket),
        _ => return Err("The policy request is incomplete."),
    };
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    match vault_protocol::windows::request_machine_protected_policy_edit(
        RequestId(id),
        protected_policy::EditRequest { vault, action },
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(state)) => Ok(state),
        Ok(Err(vault_protocol::broker::Refusal::Denied)) if ticket.is_some() => {
            Ok(State::Unconfirmed)
        }
        Ok(Err(_)) => Err("The service refused the policy request."),
        Err(BrokerOpenError::Unconfirmed(_)) => Ok(State::Pending(ticket.unwrap_or(RequestId(id)))),
        Err(_) => Err("Could not reach the installed Mexasafe service."),
    }
}

/// The vault is unlocked, unlocking or still locking, so recovery must wait.
fn dashboard_unlocked(window: HWND) -> bool {
    use vault_protocol::broker::protected_session::State;
    LOCK_REQUEST.with_borrow(Option::is_some)
        || matches!(
            dashboard_session_state(window),
            Some(State::Unlocked { .. } | State::Unlocking | State::Locking)
        )
}

/// More options: Lock now stays available unless the service reports the vault
/// locked and nothing is open here. An unknown or stale state keeps it on.
fn more_lock_enabled(
    state: Option<vault_protocol::broker::protected_session::State>,
    open_here: bool,
    locking: bool,
) -> bool {
    use vault_protocol::broker::protected_session::State;
    !locking && (open_here || state != Some(State::Locked))
}

fn update_dashboard_controls(window: HWND) {
    use vault_protocol::broker::protected_session::State;
    let can_lock = more_lock_enabled(
        dashboard_session_state(window),
        OPEN_MONITOR.with_borrow(Option::is_some) || HANDOFF_MONITOR.with_borrow(Option::is_some),
        LOCK_REQUEST.with_borrow(Option::is_some),
    );
    // SAFETY: the lock button belongs to the live desktop window.
    unsafe {
        EnableWindow(
            GetDlgItem(window, i32::from(LOCK_BUTTON)),
            i32::from(can_lock),
        )
    };
    if !dashboard_visible() || SERVICE_PAGE.with_borrow(Option::is_some) {
        return;
    }
    let state = dashboard_session_state(window);
    let active = matches!(state, Some(State::Unlocked { .. }));
    let owned = active_protected_folder(window).is_some();
    let busy = REQUEST.with_borrow(Option::is_some);
    let assigned = DASHBOARD_POLICY.with_borrow(|rows| {
        rows.iter()
            .any(|row| matches!(row, protected_policy::Row::Folder { .. }))
    });
    let locking = LOCK_REQUEST.with_borrow(Option::is_some) || state == Some(State::Locking);
    let locked = state == Some(State::Locked) && !locking;
    let unlocking = state == Some(State::Unlocking);
    let can_manage = !busy && (locked || (active && !locking));
    home::update_step(window, locked, active);
    set_label(
        window,
        DASHBOARD_LOCK_STATE,
        if KEY_API_UNAVAILABLE.get() && state.is_none() {
            home::tr("Key unavailable", "Llave no disponible")
        } else if ENROLLMENT_NEEDED.get() {
            "Security key not set up"
        } else if locked && let Some(heading) = home::step_heading() {
            heading
        } else if locking {
            "Locking vault access…"
        } else if active && DASHBOARD_SESSION.with_borrow(|session| session.unsaved) {
            home::tr("Open · Unsaved changes", "Abierta · Cambios sin guardar")
        } else if active && DASHBOARD_SESSION.with_borrow(|session| session.burst) {
            home::tr("Open · Rapid changes", "Abierta · Muchos cambios")
        } else if active && DASHBOARD_SESSION.with_borrow(|session| session.low_capacity) {
            home::tr("Open · Low capacity", "Abierta · Poco espacio")
        } else if active {
            "Vault unlocked"
        } else if unlocking {
            "Waiting for protected access"
        } else if locked && KEY_REMOVED.get() {
            "Vault locked: key removed"
        } else if locked {
            "Vault locked"
        } else if DASHBOARD_SESSION.with_borrow(|session| session.unavailable) {
            home::tr("Access status unavailable", "Estado no disponible")
        } else {
            "Checking vault state…"
        },
    );
    set_label(
        window,
        DASHBOARD_UNLOCK,
        if active { "Open folder" } else { "Unlock" },
    );
    // SAFETY: The dashboard actions belong to the live launcher.
    unsafe {
        for (id, enabled) in [
            (
                DASHBOARD_UNLOCK,
                assigned
                    && !busy
                    && ((locked && !KEY_API_UNAVAILABLE.get()) || (active && !locking)),
            ),
            (DASHBOARD_LOCK, (active || unlocking) && !locking),
            (
                PROTECTED_RESTORE,
                !busy && ((owned && !locking) || PROTECTED_RESTORE_TICKET.get().is_some()),
            ),
            (
                DASHBOARD_STOP,
                !busy
                    && ((assigned && locked)
                        || (owned && !locking)
                        || PROTECTED_RELEASE_TICKET.get().is_some()),
            ),
            (
                DASHBOARD_BACKUP,
                !busy
                    && ((locked && !BACKUP_UNCONFIGURED.get())
                        || PROTECTED_BACKUP_TICKET.get().is_some_and(|(owner, _)| {
                            read_id(window, VAULT_FIELD) == Some(owner.0)
                        })),
            ),
            (DASHBOARD_EDIT_FOLDERS, can_manage),
            (DASHBOARD_EDIT_PROGRAMS, can_manage),
            // A lost key leaves the vault locked; recovery replaces it.
            // Enabled while unlocked too, so a click can say why it must wait.
            (DASHBOARD_RECOVERY, !busy),
        ] {
            EnableWindow(GetDlgItem(window, i32::from(id)), i32::from(enabled));
        }
    }
    home::layout(window, active || unlocking || locking || owned, busy);
    home::folder_states(window, state);
}

fn open_update_details(window: HWND) {
    run_request(window, "Reading verified update details…", || {
        reviewed_update()
            .map(Completed::UpdateDetails)
            .map_err(|_| "The protected update details could not be verified.")
    });
}

fn present_update_review(window: HWND, review: &UpdateReview) -> bool {
    if dialogs::show_update_details(window, review)
        && let UpdateReview::Available(update) = review
    {
        match dialogs::start_reviewed_update(window, update) {
            Ok(()) => {
                // SAFETY: The desktop window is live on this UI thread.
                unsafe { DestroyWindow(window) };
                return true;
            }
            Err(reason) => status(window, reason),
        }
    }
    false
}

fn check_service(window: HWND) {
    if SERVICE_DIALOG.get() {
        return;
    }
    if SERVICE_PAGE.with(|page| page.borrow().is_some()) {
        set_label(
            window,
            SERVICE_DIAGNOSTIC,
            home::tr(
                "Checking the installed Mexasafe service…",
                "Consultando el servicio de Mexasafe…",
            ),
        );
    }
    run_request(
        window,
        home::tr(
            "Checking the installed Mexasafe service…",
            "Consultando el servicio de Mexasafe…",
        ),
        || {
            Ok(Completed::ServiceChecked(
                probe_service_status().map(|()| security_key_api_version()),
            ))
        },
    );
}

fn show_locked_page(window: HWND) {
    if dashboard_visible() {
        update_dashboard_controls(window);
        return;
    }
    if LOCKED_PAGE.with_borrow(Option::is_some) {
        return;
    }
    let mut visible = Vec::new();
    // SAFETY: Enumerate live child controls and preserve their visibility for the return path.
    unsafe {
        let status = GetDlgItem(window, i32::from(STATUS_LABEL));
        // A visible Home toggle stays, so the locked page leads back to the dashboard.
        let home = GetDlgItem(window, i32::from(DASHBOARD_MORE));
        let mut child = GetWindow(window, GW_CHILD);
        while !child.is_null() {
            if child != status && child != home && IsWindowVisible(child) != 0 {
                visible.push(child);
                ShowWindow(child, SW_HIDE);
            }
            child = GetWindow(child, GW_HWNDNEXT);
        }
        LOCKED_PAGE.with(|page| page.replace(Some(visible)));
        // Top right, where the Home page keeps More…, clear of the centred lock.
        SetWindowPos(
            home,
            null_mut(),
            601,
            22,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        for id in LOCKED_CONTROLS {
            ShowWindow(GetDlgItem(window, i32::from(id)), SW_SHOWNA);
        }
        SetFocus(GetDlgItem(window, i32::from(LOCKED_UNLOCK)));
    }
    appearance::invalidate(window);
}

fn close_locked_page(window: HWND) {
    let Some(visible) = LOCKED_PAGE.with(|page| page.take()) else {
        return;
    };
    // SAFETY: The saved HWNDs belong to the live parent, which owns the child controls.
    unsafe {
        for id in LOCKED_CONTROLS {
            ShowWindow(GetDlgItem(window, i32::from(id)), SW_HIDE);
        }
        for child in visible {
            ShowWindow(child, SW_SHOWNA);
        }
        if !dashboard_visible() {
            // Back beside the More options title.
            SetWindowPos(
                GetDlgItem(window, i32::from(DASHBOARD_MORE)),
                null_mut(),
                340,
                25,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    appearance::invalidate(window);
    set_controls(window, REQUEST.with_borrow(Option::is_none));
}

fn show_service_page(window: HWND, problem: ServiceStatusError) {
    let already_open = SERVICE_PAGE.with_borrow_mut(|page| {
        if let Some(page) = page {
            page.problem = problem;
            true
        } else {
            false
        }
    });
    if !already_open {
        let mut visible_controls = Vec::new();
        // SAFETY: Enumerates and hides only existing children of this UI window.
        let menu = unsafe {
            let mut child = GetWindow(window, GW_CHILD);
            while !child.is_null() {
                if IsWindowVisible(child) != 0 {
                    visible_controls.push(child);
                    ShowWindow(child, SW_HIDE);
                }
                child = GetWindow(child, GW_HWNDNEXT);
            }
            let menu = GetMenu(window);
            SetMenu(window, null_mut());
            menu
        };
        SERVICE_PAGE.with(|page| {
            page.replace(Some(ServicePage {
                problem,
                visible_controls,
                menu,
            }))
        });
        // SAFETY: The status controls and their parent are live on this UI thread.
        unsafe {
            for id in SERVICE_CONTROLS {
                ShowWindow(GetDlgItem(window, i32::from(id)), SW_SHOWNA);
            }
            SetWindowPos(
                window,
                null_mut(),
                0,
                0,
                WINDOW_WIDTH,
                SERVICE_HEIGHT,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    let heading = match problem {
        ServiceStatusError::UnverifiedRelease | ServiceStatusError::UnverifiedIdentity => home::tr(
            "Vault service could not be verified",
            "No se pudo verificar el servicio",
        ),
        ServiceStatusError::AccountDenied => home::tr(
            "Vault access unavailable",
            "Acceso a la bóveda no disponible",
        ),
        ServiceStatusError::IncompatibleProtocol => home::tr(
            "Vault service version is incompatible",
            "Versión del servicio incompatible",
        ),
        _ => home::tr(
            "Vault service unavailable",
            "Servicio de la bóveda no disponible",
        ),
    };
    set_label(window, SERVICE_HEADING, heading);
    set_label(window, SERVICE_GUIDANCE, dialogs::service_guidance(problem));
    appearance::invalidate(window);
    set_label(
        window,
        SERVICE_DIAGNOSTIC,
        &localized_format!(
            "Diagnostic ID {}",
            "Código de diagnóstico {}",
            problem.diagnostic_id()
        ),
    );
    set_controls(window, true);
    // A new installation keeps the service stopped until recovery is set up,
    // so offer the recovery options that run first setup.
    let recovery = if matches!(problem, ServiceStatusError::ServiceInactive) {
        SW_SHOWNA
    } else {
        SW_HIDE
    };
    // SAFETY: The retry and recovery controls are live children of this window.
    unsafe {
        ShowWindow(GetDlgItem(window, i32::from(SERVICE_RECOVERY)), recovery);
        SetFocus(GetDlgItem(window, i32::from(SERVICE_RETRY)));
    }
}

fn close_service_page(window: HWND) {
    let Some(page) = SERVICE_PAGE.with(|page| page.take()) else {
        return;
    };
    // SAFETY: The window owns these controls and the detached menu.
    unsafe {
        for id in SERVICE_CONTROLS {
            ShowWindow(GetDlgItem(window, i32::from(id)), SW_HIDE);
        }
        SetMenu(window, page.menu);
        fit_vault_window(window);
        for control in page.visible_controls {
            ShowWindow(control, SW_SHOWNA);
        }
    }
    appearance::invalidate(window);
    set_controls(window, true);
    // SAFETY: Restores the standard starting focus after a successful retry.
    unsafe { SetFocus(GetDlgItem(window, i32::from(CHOOSE_VAULT))) };
}

fn open_vault_management(window: HWND) {
    if REQUEST.with_borrow(Option::is_some) || SERVICE_PAGE.with_borrow(Option::is_some) {
        return;
    }
    let vault = read_id(window, VAULT_FIELD);
    let file = resource_scope(window);
    let locked = LOCKED_PAGE.with_borrow(Option::is_some);
    let choice = choose_vault_management(
        window,
        vault.is_some(),
        file.is_some() && !metadata_mode(window) && !locked,
        OPTIONS_OPEN.get(),
        locked,
    );
    // SAFETY: The modal dialog can process messages that close its owner.
    if (unsafe { IsWindow(window) }) == 0
        || REQUEST.with_borrow(Option::is_some)
        || SERVICE_PAGE.with_borrow(Option::is_some)
        || read_id(window, VAULT_FIELD) != vault
    {
        return;
    }
    let choice = match choice {
        Ok(Some(choice)) => choice,
        Ok(None) => return,
        Err(reason) => {
            status(window, reason);
            return;
        }
    };
    if (matches!(choice, APP_REQUIREMENTS_BUTTON | SHARING_MENU) && resource_scope(window) != file)
        || (choice == APP_REQUIREMENTS_BUTTON && metadata_mode(window))
    {
        status(
            window,
            home::tr(
                "The selected file changed. Open Folders, programs again.",
                "El archivo seleccionado cambió. Vuelve a abrir Carpetas y programas.",
            ),
        );
        return;
    }
    // SAFETY: The ID comes from this window's action list and carries no data or authority.
    unsafe { SendMessageW(window, WM_COMMAND, usize::from(choice), 0) };
}

fn choose_vault_management(
    window: HWND,
    vault_selected: bool,
    file_selected: bool,
    advanced_open: bool,
    locked: bool,
) -> Result<Option<u16>, &'static str> {
    let mut actions =
        vault_management_actions(vault_selected, file_selected, advanced_open, locked);
    actions.retain(|(id, _)| home::business_action(*id));
    let buttons = actions
        .iter()
        .map(|&(id, label)| dialogs::task_button(i32::from(id), label))
        .collect::<Vec<_>>();
    let choice = dialogs::action_cards(
        window,
        localized_wide!(
            "Mexasafe · Folders and programs",
            "Mexasafe · Carpetas y programas"
        ),
        localized_wide!(
            "Manage folders and programs",
            "Administrar carpetas y programas"
        ),
        "",
        &buttons,
    )?;
    Ok(actions
        .iter()
        .find_map(|&(id, _)| (i32::from(id) == choice).then_some(id)))
}

/// Folders and apps cards. ADR 0801 first-release actions show by default;
/// folder imports, app requests and parked areas only with advanced options.
fn vault_management_actions(
    vault_selected: bool,
    file_selected: bool,
    advanced_open: bool,
    locked: bool,
) -> Vec<(u16, *const u16)> {
    let mut actions = vec![(
        OPEN_EXPLORER,
        localized_wide!(
            "Open Mexasafe in File Explorer",
            "Abrir Mexasafe en el Explorador de archivos"
        ),
    )];
    if advanced_open {
        actions.push((
            OPEN_IMPORTED_FOLDERS,
            localized_wide!(
                "Open an imported folder in File Explorer",
                "Abrir una carpeta importada en el Explorador de archivos"
            ),
        ));
    }
    if vault_selected {
        // The same edits as Home's Manage folders and Manage programs buttons.
        actions.extend([
            (
                DASHBOARD_EDIT_FOLDERS,
                localized_wide!(
                    "Manage folders\nAdd or remove a protected folder.",
                    "Administrar carpetas\nAgrega o quita una carpeta protegida."
                ),
            ),
            (
                DASHBOARD_EDIT_PROGRAMS,
                localized_wide!(
                    "Manage programs\nAllow a program or remove one.",
                    "Administrar programas\nAutoriza o quita un programa."
                ),
            ),
        ]);
        actions.push((
            SET_UP_MEXASAFE_FOLDER,
            localized_wide!("Set up the Mexasafe folder\nCreate an empty protected folder in File Explorer.", "Configurar la carpeta Mexasafe\nCrea una carpeta protegida vacía en el Explorador de archivos."),
        ));
        if advanced_open {
            actions.extend([
                (
                    MIGRATION_MENU,
                    localized_wide!("Import a copy of an existing folder\nThe original folder stays readable and unprotected.", "Importar una copia de una carpeta existente\nLa carpeta original sigue legible y sin protección."),
                ),
                (
                    ADD_APPROVED_APP,
                    localized_wide!("Request app approval\nChoose an installed app or browse for an .exe or .msi.", "Solicitar autorización para un programa\nElige un programa instalado o busca un archivo .exe o .msi."),
                ),
                (APP_REVIEW_STATUS, localized_wide!("App approval requests", "Solicitudes de autorización de programas")),
            ]);
            if file_selected {
                actions.push((
                    APP_REQUIREMENTS_BUTTON,
                    localized_wide!("Approved apps\nView the apps and access available for the selected file.", "Programas autorizados\nConsulta los programas y permisos disponibles para el archivo seleccionado."),
                ));
            }
        }
        actions.push((
            SECURITY_KEYS_MENU,
            localized_wide!("Security keys", "Llaves de seguridad"),
        ));
    } else {
        actions.push((
            CHOOSE_VAULT,
            localized_wide!(
                "Choose vault\nSelect a vault assigned to your Windows account.",
                "Elegir bóveda\nSelecciona una bóveda asignada a tu cuenta de Windows."
            ),
        ));
    }
    if vault_selected && !locked {
        actions.push((
            VAULT_BACKUP_MENU,
            localized_wide!("Vault backup\nCheck backup verification and view recovery instructions.", "Respaldo de la bóveda\nConsulta la verificación del respaldo y las instrucciones de recuperación."),
        ));
        if advanced_open {
            actions.extend([
                (
                    VAULT_ACTIVITY_BUTTON,
                    localized_wide!("Vault activity", "Actividad de la bóveda"),
                ),
                (SHARING_MENU, localized_wide!("Sharing", "Uso compartido")),
                (
                    DATABASE_MENU,
                    localized_wide!("Database access", "Acceso a bases de datos"),
                ),
                (
                    MANAGED_AUDIT,
                    localized_wide!("Managed audit delivery", "Envío de registros de auditoría"),
                ),
                (
                    DOMAIN_REVIEW,
                    localized_wide!("Domain access and roles", "Acceso y roles del dominio"),
                ),
            ]);
        }
    }
    if !locked {
        if vault_selected && advanced_open {
            actions.push((
                CREATE_MEXASAFE_FOLDER,
                localized_wide!(
                    "Create a vault shortcut…",
                    "Crear un acceso directo a la bóveda…"
                ),
            ));
        }
        actions.push((
            ADVANCED_VAULT_OPTIONS,
            if advanced_open {
                localized_wide!("Hide advanced options", "Ocultar opciones avanzadas")
            } else {
                localized_wide!("Show advanced options", "Mostrar opciones avanzadas")
            },
        ));
    }
    actions
}

fn toggle_vault_options(window: HWND) {
    let opened = !OPTIONS_OPEN.get();
    OPTIONS_OPEN.set(opened);
    // SAFETY: The option controls belong to the live desktop window.
    unsafe {
        for id in VAULT_OPTION_CONTROLS {
            ShowWindow(
                GetDlgItem(window, i32::from(id)),
                if opened { SW_SHOWNA } else { SW_HIDE },
            );
        }
        fit_vault_window(window);
    }
}

fn fit_origin(current: i32, start: i32, end: i32, size: i32) -> i32 {
    current.clamp(start, end.saturating_sub(size).max(start))
}

fn fit_vault_window(window: HWND) {
    use windows_sys::Win32::{
        Foundation::RECT,
        Graphics::Gdi::{
            GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
        },
    };
    let height = vault_window_height();
    let mut rect = RECT::default();
    let mut monitor = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: The live top-level window and writable rectangles are valid for
    // these synchronous calls. Both rectangles use virtual screen coordinates.
    unsafe {
        let screen = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
        let (x, y, flags) = if GetWindowRect(window, &mut rect) != 0
            && GetMonitorInfoW(screen, &mut monitor) != 0
        {
            let work = monitor.rcWork;
            (
                fit_origin(rect.left, work.left, work.right, WINDOW_WIDTH),
                fit_origin(rect.top, work.top, work.bottom, height),
                0,
            )
        } else {
            (0, 0, SWP_NOMOVE)
        };
        SetWindowPos(
            window,
            null_mut(),
            x,
            y,
            WINDOW_WIDTH,
            height,
            flags | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

fn vault_window_height() -> i32 {
    if OPTIONS_OPEN.get() {
        OPTIONS_HEIGHT
    } else {
        VAULT_HEIGHT
    }
}

fn copy_service_diagnostic(window: HWND) {
    if let Some(problem) = SERVICE_PAGE.with_borrow(|page| page.as_ref().map(|page| page.problem)) {
        let id = problem.diagnostic_id();
        let result = if dialogs::copy_public_text(window, id) {
            home::tr(
                "Diagnostic ID copied.",
                "Se copió el código de diagnóstico.",
            )
        } else {
            home::tr(
                "Could not copy the diagnostic ID.",
                "No se pudo copiar el código de diagnóstico.",
            )
        };
        set_label(
            window,
            SERVICE_DIAGNOSTIC,
            &localized_format!(
                "Diagnostic ID {id}\n{result}",
                "Código de diagnóstico {id}\n{result}"
            ),
        );
    }
}

fn run_request(
    window: HWND,
    message: &str,
    operation: impl FnOnce() -> Result<Completed, &'static str> + Send + 'static,
) {
    if REQUEST.with(|request| request.borrow().is_some()) {
        return;
    }
    // SAFETY: the timer belongs to this live UI window and uses its message loop.
    if unsafe { SetTimer(window, POLL_TIMER, 50, None) } == 0 {
        status(
            window,
            "Could not prepare the request to the Mexasafe service.",
        );
        return;
    }
    let (send, receive) = mpsc::sync_channel(1);
    let spanish = home::spanish();
    if thread::Builder::new()
        .name("mexasafe-desktop-request".into())
        .spawn(move || {
            home::use_worker_language(spanish);
            let _ = send.send(operation());
        })
        .is_err()
    {
        // SAFETY: the timer was created above for this window.
        unsafe { KillTimer(window, POLL_TIMER) };
        status(
            window,
            "Could not send the request to the Mexasafe service.",
        );
        return;
    }
    REQUEST.with(|request| request.replace(Some(receive)));
    set_controls(window, false);
    status(window, message);
}

fn poll(window: HWND) {
    let reply = REQUEST.with(|request| match request.borrow().as_ref()?.try_recv() {
        Ok(reply) => Some(reply),
        Err(TryRecvError::Disconnected) => {
            RESTORE_BATCH.with_borrow_mut(Option::take);
            Some(Err("The Mexasafe service did not confirm the request."))
        }
        Err(TryRecvError::Empty) => None,
    });
    let Some(reply) = reply else {
        let progress =
            MIGRATION_PROGRESS.with(|updates| updates.borrow().as_ref()?.try_recv().ok());
        if let Some(progress) = progress {
            status(
                window,
                &format!(
                    "{} of {} files verified. Originals remain in place.",
                    progress.verified, progress.total
                ),
            );
        }
        return;
    };
    REQUEST.with(|request| request.take());
    MIGRATION_PROGRESS.with(|progress| progress.take());
    // SAFETY: the window's timer is active until completion.
    unsafe { KillTimer(window, POLL_TIMER) };
    match reply {
        Ok(Completed::LocalVaults(page, purpose)) => {
            status(window, "");
            set_controls(window, true);
            show_local_vaults(window, page, purpose);
            return;
        }
        Ok(Completed::ExplorerSetup(vault)) => {
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                status(window, "");
                show_explorer_setup(window, vault);
            }
            return;
        }
        Ok(Completed::SetupCollections {
            request,
            page,
            mut entry,
        }) => {
            status(window, "");
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) == Some(request.vault) {
                if entry == CollectionSetupEntry::OfferRecovery && !page.entries.is_empty() {
                    match dialogs::offer_recovery_setup(window) {
                        Ok(true)
                            if read_id(window, VAULT_FIELD).map(VaultId) == Some(request.vault) =>
                        {
                            entry = CollectionSetupEntry::ChooseRecoveryPackage;
                        }
                        Ok(_) => return,
                        Err(reason) => {
                            status(window, reason);
                            return;
                        }
                    }
                }
                show_setup_collections(window, request, page, entry);
            }
            return;
        }
        Ok(Completed::ProtectedBackup(vault, state)) => {
            use vault_protocol::broker::restore::State;
            PROTECTED_BACKUP_TICKET.set(None);
            // SAFETY: the timer belongs to this window's UI thread.
            unsafe { KillTimer(window, BACKUP_TIMER) };
            let message = match state {
                State::Pending(ticket) => {
                    PROTECTED_BACKUP_TICKET.set(Some((vault, ticket)));
                    // SAFETY: the timer belongs to this window's UI thread.
                    unsafe { SetTimer(window, BACKUP_TIMER, 3000, None) };
                    home::tr(
                        "Creating the encrypted backup. Mexasafe checks its progress every few seconds.",
                        "Creando el respaldo cifrado. Mexasafe revisa el avance cada pocos segundos.",
                    )
                }
                State::Committed(VersionId(run)) => {
                    // A rotating root names the archive after the run; copy it
                    // to the user's own folders (ADR 0816).
                    run_request(
                        window,
                        home::tr(
                            "Copying the backup to your folders…",
                            "Copiando el respaldo en tus carpetas…",
                        ),
                        move || {
                            use vault_protocol::broker::Refusal;
                            let mut id = [0; 16];
                            getrandom::fill(&mut id)
                                .map_err(|_| "Could not create a request ID.")?;
                            let root =
                                match vault_protocol::windows::request_machine_backup_destination(
                                    RequestId(id),
                                    vault,
                                    Instant::now() + Duration::from_secs(5),
                                ) {
                                    Ok(Ok(Some(root))) => root,
                                    Ok(Ok(None) | Err(Refusal::Denied | Refusal::Unavailable))
                                    | Err(_) => {
                                        return Err(home::tr(
                                            "The backup was made, but its location could not be read.",
                                            "Se creó el respaldo, pero no se pudo leer su ubicación.",
                                        ));
                                    }
                                };
                            let outcomes = backup_copies::copy_run(
                                vault,
                                &root,
                                run,
                                &backup_copies::load(vault),
                            )?;
                            let message = backup_copies::summary(&outcomes);
                            if outcomes
                                .iter()
                                .any(|outcome| matches!(outcome, backup_copies::Outcome::Copied(_)))
                            {
                                Ok(Completed::BackupCopied(message))
                            } else {
                                Ok(Completed::BackupCopies(message))
                            }
                        },
                    );
                    return;
                }
                State::Declined => crate::window::home::tr(
                    "The backup request ended.",
                    "Finalizó la solicitud de respaldo.",
                ),
                State::Failed => crate::window::home::tr(
                    "The backup could not be created. Check the configured backup destination, recovery materials, and any interrupted folder return.",
                    "No se pudo crear el respaldo. Revisa el destino, los materiales de recuperación y cualquier devolución de carpeta interrumpida.",
                ),
                State::Unconfirmed => crate::window::home::tr(
                    "The service could not confirm completion. Check the configured backup destination and checkpoint.",
                    "El servicio no confirmó el resultado. Revisa el destino del respaldo y su comprobante.",
                ),
            };
            status(window, message);
            if matches!(
                state,
                State::Committed(_) | State::Failed | State::Unconfirmed
            ) {
                dialogs::show_vault_backup(window, message);
            }
        }
        Ok(Completed::BackupDestination(vault, destination)) => {
            if read_id(window, VAULT_FIELD) != Some(vault.0) {
                set_controls(window, true);
                return;
            }
            let Some(destination) = destination else {
                BACKUP_UNCONFIGURED.set(true);
                status(window, BACKUP_NOT_SET_UP);
                set_controls(window, true);
                return;
            };
            status(window, "");
            set_controls(window, true);
            let mut targets = backup_copies::load(vault);
            loop {
                let choice = dialogs::confirm_vault_backup(window, &destination, &targets);
                if read_id(window, VAULT_FIELD) != Some(vault.0) {
                    return;
                }
                match choice {
                    Ok(dialogs::BackupChoice::BackUp) => start_vault_backup(window, vault, None),
                    Ok(dialogs::BackupChoice::ChooseFolders) => {
                        match dialogs::choose_backup_folders(window, &mut targets)
                            .and_then(|()| backup_copies::save(vault, &targets))
                        {
                            Ok(()) => {
                                home::refresh(window);
                                continue;
                            }
                            Err(reason) => status(window, reason),
                        }
                    }
                    Ok(dialogs::BackupChoice::History) => {
                        run_request(
                            window,
                            home::tr("Reading backup history…", "Consultando respaldos…"),
                            move || {
                                Ok(Completed::BackupHistory(
                                    vault,
                                    backup_copies::history(vault, &targets),
                                ))
                            },
                        );
                    }
                    Ok(dialogs::BackupChoice::Check) => {
                        run_request(
                            window,
                            home::tr(
                                "Checking the newest backup with your recovery drive…",
                                "Verificando el último respaldo con tu unidad de recuperación…",
                            ),
                            move || {
                                backup_copies::check_newest(vault, &backup_copies::load(vault))
                                    .map(Completed::BackupVerified)
                            },
                        );
                    }
                    Ok(dialogs::BackupChoice::Cancel) => {}
                    Err(reason) => status(window, reason),
                }
                break;
            }
            return;
        }
        Ok(Completed::RestorePreview(preview)) => {
            status(window, "");
            set_controls(window, true);
            preview.review(window);
            return;
        }
        Ok(Completed::BackupHistory(vault, copies)) => {
            set_controls(window, true);
            if read_id(window, VAULT_FIELD) != Some(vault.0) {
                return;
            }
            if copies.is_empty() {
                status(
                    window,
                    home::tr(
                        "No matching copies are available. Check the backup folders and drives.",
                        "No hay copias disponibles. Revisa las carpetas y unidades de respaldo.",
                    ),
                );
                return;
            }
            let labels: Vec<_> = copies.iter().map(|copy| copy.label(vault)).collect();
            match dialogs::choose_option(
                window,
                localized_wide!("Backup history", "Historial de respaldos"),
                localized_wide!(
                    "Choose a copy to check with your recovery drive.",
                    "Elige una copia para verificarla con la unidad de recuperación."
                ),
                &labels,
                None,
            ) {
                Ok(Some(index)) if read_id(window, VAULT_FIELD) == Some(vault.0) => {
                    let selected = copies.into_iter().nth(index).unwrap();
                    run_request(
                        window,
                        home::tr("Checking backup…", "Verificando respaldo…"),
                        move || selected.check(vault).map(Completed::BackupCopies),
                    );
                }
                Err(reason) => status(window, reason),
                _ => status(window, ""),
            }
            return;
        }
        Ok(Completed::BackupCurrent) => {
            status(window, LOCK_CLOSED);
            home::refresh(window);
        }
        Ok(Completed::BackupCopies(message)) => {
            status(window, "");
            home::refresh(window);
            dialogs::show_vault_backup(window, &message);
        }
        Ok(Completed::BackupCopied(message)) => {
            status(window, "");
            home::refresh(window);
            dialogs::show_vault_backup(window, &message);
        }
        Ok(Completed::BackupVerified(message)) => {
            status(window, "");
            home::refresh(window);
            dialogs::show_vault_backup(window, &message);
        }
        Ok(Completed::HistoryContents(checkpoint, page)) => {
            status(window, "");
            set_controls(window, true);
            checkpoint.show(window, page);
            return;
        }
        Ok(Completed::ProtectedHistory(mount, path, page)) => {
            status(window, "");
            set_controls(window, true);
            show_protected_history(window, mount, path, page);
            return;
        }
        Ok(Completed::ProtectedRestore(mount, ticket, result)) => {
            show_protected_restore(window, mount, ticket, result);
            if REQUEST.with_borrow(Option::is_some) {
                return;
            }
        }
        Ok(Completed::ProtectedRelease(target, state)) => {
            use protected_release::State;
            PROTECTED_RELEASE_TICKET.set(None);
            // The folder's open monitor sees its workspace go away while the
            // return runs; report that as the return, not as a lapsed workspace.
            let mark = |released: bool, releasing: bool| {
                if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
                    OPEN_MONITOR.with_borrow_mut(|monitor| {
                        if let Some(monitor) = monitor.as_mut()
                            && matches!(monitor.subject, OpenSubject::ProtectedFolder(current) if current == vault)
                        {
                            monitor.released = released;
                            monitor.releasing = releasing;
                        }
                    });
                }
            };
            if !matches!(state, State::Pending(_) | State::Returned) {
                mark(false, false);
            }
            match state {
                State::Pending(ticket) => {
                    PROTECTED_RELEASE_TICKET.set(Some((target, ticket)));
                    mark(false, true);
                    status(
                        window,
                        "Approve with your security key. Select Stop protecting a folder again to check progress.",
                    );
                }
                State::Returned => {
                    mark(true, false);
                    set_controls(window, true);
                    load_dashboard_policy(window);
                    status(window, FOLDER_RETURNED);
                    return;
                }
                State::Declined => status(window, "The folder return approval ended."),
                State::Failed => status(
                    window,
                    "The folder return did not complete. Close open files and unlock the folder before starting a new return.",
                ),
                State::Published => status(
                    window,
                    "The service could not confirm that the folder return finished. Check the original folder and use Stop protecting a folder again with the vault locked.",
                ),
                State::InsufficientSpace { required, free } => status(
                    window,
                    &format!(
                        "The original volume needs {required} bytes for this folder. It has {free} bytes available."
                    ),
                ),
            }
        }
        Ok(Completed::EnrollmentNeeded(vault)) => {
            if dashboard_visible() && read_id(window, VAULT_FIELD).is_none_or(|id| id == vault.0) {
                // Security keys enrolls for the vault in this field.
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
                ENROLLMENT_NEEDED.set(!home::restoring());
                home::refresh(window);
                if home::restoring() {
                    set_controls(window, true);
                    home::offer_replacement(window);
                    return;
                }
                status(window, "");
            }
        }
        Ok(Completed::DashboardPolicy(vault, rows, restored, setup)) => {
            ENROLLMENT_NEEDED.set(false);
            show_dashboard_policy(window, vault, rows, setup);
            // A folder added from Manage folders goes straight on to its setup.
            // It stays pending until a reload shows the approved folder.
            let added = FOLDER_TO_SET_UP.with_borrow(|added| {
                let added = added.as_deref()?;
                DASHBOARD_POLICY.with_borrow(|policy| {
                    policy.iter().find_map(|row| match row {
                        protected_policy::Row::Folder { path, collection }
                            if path.eq_ignore_ascii_case(added) =>
                        {
                            Some(*collection)
                        }
                        _ => None,
                    })
                })
            });
            if let Some(collection) = added {
                FOLDER_TO_SET_UP.with_borrow_mut(Option::take);
                check_dedicated_setup(window, first_import::Scope { vault, collection }, true);
            } else if let Some(unix_seconds) = restored
                && !RECOVERY_SHOWN.replace(true)
            {
                review_vault_recovery(window, vault, unix_seconds);
            }
        }
        Ok(Completed::RecoverySetup(exit)) => {
            if exit == 0 {
                if SERVICE_PAGE.with_borrow(Option::is_some) {
                    check_service(window);
                } else {
                    load_dashboard_policy(window);
                }
                status(
                    window,
                    "Recovery is set up. Keep the unlock key and the recovery package apart. Next, set up your security key and the Mexasafe folder.",
                );
            } else {
                let message = format!(
                    "Setup did not finish (exit code {exit}). Run mexasafe-setup configure from an administrator command prompt to see the reason."
                );
                set_label(window, SERVICE_DIAGNOSTIC, &message);
                status(window, &message);
            }
        }
        Ok(Completed::DashboardPolicyEdit(vault, result)) => {
            use vault_protocol::broker::restore::State;
            DASHBOARD_EDIT_TICKET.set(None);
            match result {
                State::Pending(ticket) => {
                    DASHBOARD_EDIT_TICKET.set(Some((vault, ticket)));
                    status(
                        window,
                        home::tr(
                            "Approve with your security key. Open Manage folders or Manage programs again to check status.",
                            "Aprueba con tu llave. Abre Administrar carpetas o Administrar programas para consultar el resultado.",
                        ),
                    );
                }
                State::Committed(_) => {
                    set_controls(window, true);
                    load_dashboard_policy(window);
                    return;
                }
                State::Declined => {
                    FOLDER_TO_SET_UP.with_borrow_mut(Option::take);
                    status(
                        window,
                        home::tr(
                            "Policy approval ended.",
                            "Finalizó la aprobación del cambio.",
                        ),
                    )
                }
                State::Failed => {
                    FOLDER_TO_SET_UP.with_borrow_mut(Option::take);
                    status(
                        window,
                        "The service refused the change. A folder can be removed only while it holds no protected files, and a program only if it has a trusted digital signature.",
                    )
                }
                State::Unconfirmed => {
                    FOLDER_TO_SET_UP.with_borrow_mut(Option::take);
                    status(
                        window,
                        "The service could not confirm the policy change. Check the installed policy before retrying.",
                    )
                }
            }
        }
        Ok(Completed::DatabaseRecovery(vault, verification)) => {
            status(window, "");
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
                set_controls(window, true);
                return;
            }
            let action = dialogs::show_database_recovery(window, vault, verification);
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                match action {
                    Ok(dialogs::DatabaseRecoveryAction::Refresh) => {
                        check_database_recovery(window, vault)
                    }
                    Ok(dialogs::DatabaseRecoveryAction::Close) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::VaultActivity(vault, entries, review)) => {
            status(window, "");
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
                set_controls(window, true);
                return;
            }
            let action = dialogs::show_vault_activity(window, &entries, review.as_ref());
            set_controls(window, true);
            match action {
                Ok(dialogs::ActivityAction::Refresh) => open_vault_activity(window),
                Ok(dialogs::ActivityAction::UpdateDetails) => open_update_details(window),
                Ok(dialogs::ActivityAction::ReviewUpdate) => {
                    if let Some(review) = &review {
                        present_update_review(window, review);
                    }
                }
                Ok(dialogs::ActivityAction::ReviewRecovery(unix_seconds)) => {
                    review_vault_recovery(window, vault, unix_seconds);
                }
                Ok(dialogs::ActivityAction::Close) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::ManagedAudit {
            vault,
            delivery,
            entries,
        }) => {
            let current = || read_id(window, VAULT_FIELD).map(VaultId) == Some(vault);
            if !current() {
                set_controls(window, true);
                return;
            }
            status(window, "");
            let action = dialogs::show_managed_audit(
                window,
                delivery,
                entries.as_deref().map_err(|reason| *reason),
            );
            set_controls(window, true);
            if current() {
                match action {
                    Ok(dialogs::ManagedAuditAction::Refresh) => open_managed_audit(window),
                    Ok(dialogs::ManagedAuditAction::ReviewPolicy) => {
                        open_policy_revision(window, vault)
                    }
                    Ok(dialogs::ManagedAuditAction::Close) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::ManagedReview(result)) => {
            managed_review::show(window, result);
            return;
        }
        Ok(Completed::PolicyRevision(vault, revision)) => {
            let current = || read_id(window, VAULT_FIELD).map(VaultId) == Some(vault);
            if !current() {
                set_controls(window, true);
                return;
            }
            status(window, "");
            let action = dialogs::show_policy_revision(window, vault, revision);
            set_controls(window, true);
            if current() {
                match action {
                    Ok(dialogs::PolicyRevisionAction::Roles) => open_domain_review(window),
                    Ok(dialogs::PolicyRevisionAction::Close) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::DomainReview(request, page)) => {
            let current = || read_id(window, VAULT_FIELD).map(VaultId) == Some(request.vault);
            if !current() {
                set_controls(window, true);
                return;
            }
            status(window, "");
            let choice = dialogs::show_domain_review(
                window,
                request,
                page.as_ref().map_err(|reason| *reason),
            );
            set_controls(window, true);
            if !current() {
                return;
            }
            let step = domain_review::PAGE_LIMIT as u16;
            let next = match choice {
                Ok(dialogs::DomainReviewAction::Switch) => domain_review::Request {
                    kind: match request.kind {
                        domain_review::Kind::Roles => domain_review::Kind::GroupGrants,
                        domain_review::Kind::GroupGrants => domain_review::Kind::Roles,
                    },
                    offset: 0,
                    ..request
                },
                Ok(dialogs::DomainReviewAction::Next) => domain_review::Request {
                    offset: request.offset.saturating_add(step),
                    ..request
                },
                Ok(dialogs::DomainReviewAction::Previous) => domain_review::Request {
                    offset: request.offset.saturating_sub(step),
                    ..request
                },
                Ok(dialogs::DomainReviewAction::Close) => return,
                Err(reason) => {
                    status(window, reason);
                    return;
                }
            };
            request_domain_review(window, next);
            return;
        }
        Ok(Completed::UpdateDetails(review)) => {
            status(window, "");
            if present_update_review(window, &review) {
                return;
            }
        }
        // The demo build shows the screens on a PC without key support.
        Ok(Completed::ServiceChecked(Ok(version)))
            if version < MIN_SECURITY_KEY_API_VERSION
                && !cfg!(all(debug_assertions, feature = "desktop-demo")) =>
        {
            SERVICE_REPORT.set(false);
            close_service_page(window);
            KEY_API_UNAVAILABLE.set(true);
            home::refresh(window);
            update_dashboard_controls(window);
            home::show_compatibility_status(window);
            SERVICE_DIALOG.set(true);
            dialogs::show_key_compatibility(window, version);
            SERVICE_DIALOG.set(false);
        }
        Ok(Completed::ServiceChecked(Ok(_))) => {
            KEY_API_UNAVAILABLE.set(false);
            close_service_page(window);
            status(window, "");
            if SERVICE_REPORT.replace(false) {
                // SAFETY: The owner is the live launcher window on the UI thread.
                unsafe {
                    MessageBoxW(
                        window,
                        localized_wide!(
                            "The Mexasafe service is running, and Windows security-key support is available.",
                            "El servicio de Mexasafe está activo y Windows permite usar llaves de seguridad."
                        ),
                        localized_wide!(
                            "Mexasafe · Service status",
                            "Mexasafe · Estado del servicio"
                        ),
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
            }
            if dashboard_visible() {
                load_dashboard_policy(window);
                return;
            }
            if read_id(window, VAULT_FIELD).is_none() {
                show_locked_page(window);
            }
            status(
                window,
                if read_id(window, VAULT_FIELD).is_some() {
                    home::tr(
                        "The vault service is ready.",
                        "El servicio de la bóveda está listo.",
                    )
                } else {
                    ""
                },
            );
        }
        Ok(Completed::ServiceChecked(Err(problem))) => {
            SERVICE_REPORT.set(false);
            status(window, dialogs::service_guidance(problem));
            if OPEN_MONITOR.with_borrow(Option::is_none)
                && HANDOFF_MONITOR.with_borrow(Option::is_none)
            {
                show_service_page(window, problem);
                return;
            }
            SERVICE_DIALOG.set(true);
            let check_again = dialogs::show_service_problem(window, problem);
            SERVICE_DIALOG.set(false);
            set_controls(window, true);
            if check_again {
                check_service(window);
            }
            return;
        }
        Ok(Completed::Open { receipt, subject }) => {
            status(window, "");
            monitor_open(
                window,
                receipt,
                subject,
                OpenMonitorSlot::Primary,
                open_description(subject),
            );
        }
        Ok(Completed::HandoffOpen {
            receipt,
            subject,
            app,
            mode,
        }) => {
            status(window, "");
            let access = match mode {
                Mode::View => home::tr("View only", "Solo lectura"),
                Mode::Edit => home::tr("View and save in vault", "Ver y guardar en la bóveda"),
            };
            monitor_open(
                window,
                receipt,
                subject,
                OpenMonitorSlot::Handoff,
                format!("{app} · {access}"),
            );
        }
        Ok(Completed::Databases {
            vault,
            access,
            page,
        }) => {
            if page.entries.is_empty() {
                status(
                    window,
                    "No configured database is available for this access scope.",
                );
                set_controls(window, true);
                return;
            }
            status(window, "");
            let selected = dialogs::choose_database(window, &page);
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
                return;
            }
            match selected {
                Ok(Some(dialogs::DatabaseChoice::Resource(resource))) => {
                    sql_server::open_selected_database(window, vault, resource, access);
                }
                Ok(Some(dialogs::DatabaseChoice::NextPage)) => {
                    let after = page.entries.last().map(|entry| entry.resource);
                    browse_databases(window, vault, access, after);
                }
                Ok(None) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::DatabasePermissions { vault, database }) => {
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
                set_controls(window, true);
                return;
            }
            status(window, "");
            let selected = dialogs::review_database_permissions(window, &database);
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                match selected {
                    Ok(Some(access)) => submit_database(window, vault, database.resource, access),
                    Ok(None) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::Resources {
            vault,
            metadata,
            page,
        }) => show_resources(window, vault, metadata, page),
        Ok(Completed::AppRequirements(request, available)) => {
            set_controls(window, true);
            let scope = vault_cli::app_review::Scope::File(request.resource);
            if current_app_review(window, request.vault, scope) {
                if request.after.is_some()
                    && available.as_ref().is_ok_and(|page| page.entries.is_empty())
                {
                    status(window, "No additional approved apps are available.");
                    return;
                }
                status(window, available.as_ref().err().copied().unwrap_or(""));
                let choice = dialogs::show_app_requirements(
                    window,
                    available.as_ref().ok(),
                    dialogs::AppRequirementsContext::Launcher,
                );
                if !current_app_review(window, request.vault, scope) {
                    return;
                }
                match choice {
                    dialogs::AppRequirementsAction::Draft => {
                        prepare_app_review(window, request.vault, scope, None)
                    }
                    dialogs::AppRequirementsAction::NextPage => {
                        if let Some(last) = available
                            .as_ref()
                            .ok()
                            .filter(|page| page.more)
                            .and_then(|page| page.entries.last())
                        {
                            fetch_app_requirements(
                                window,
                                profiles::Request {
                                    after: Some(last.profile),
                                    ..request
                                },
                            );
                        }
                    }
                    dialogs::AppRequirementsAction::Close => {}
                }
            }
            return;
        }
        Ok(Completed::AppReviewReady(request)) => {
            set_controls(window, true);
            status(window, "");
            prepare_app_review(
                window,
                request.vault,
                vault_cli::app_review::Scope::File(request.resource),
                None,
            );
            return;
        }
        Ok(Completed::AppReviewFolders(vault, pages)) => {
            set_controls(window, true);
            status(window, "");
            choose_app_review_folder(window, vault, pages);
            return;
        }
        Ok(Completed::FolderAppReviewReady(vault, candidate, folder_label)) => {
            set_controls(window, true);
            let scope = vault_cli::app_review::Scope::Folder(candidate.collection);
            if current_app_review(window, vault, scope) {
                status(window, "");
                match dialogs::confirm_folder_app_review(
                    window,
                    &candidate,
                    folder_label.as_deref(),
                ) {
                    Ok(true) if current_app_review(window, vault, scope) => {
                        run_request(
                            window,
                            home::tr(
                                "Sending the app approval request…",
                                "Enviando la solicitud de autorización del programa…",
                            ),
                            move || {
                                let reply = vault_cli::app_review::send(
                                    broker_app_review::Request::Submit {
                                        vault,
                                        candidate: candidate.as_borrowed(),
                                    },
                                )?;
                                if reply != broker_app_review::Reply::Accepted {
                                    return Err(home::tr(
                                        "The service returned an unexpected app approval reply.",
                                        "El servicio devolvió una respuesta inesperada al autorizar el programa.",
                                    ));
                                }
                                Ok(Completed::FolderAppReviewQueued(
                                    vault,
                                    candidate.collection,
                                ))
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::FolderAppReviewQueued(vault, collection)) => {
            set_controls(window, true);
            if current_app_review(
                window,
                vault,
                vault_cli::app_review::Scope::AdministratorChoice,
            ) {
                list_folder_app_reviews(window, vault, Some(collection), None);
            }
            return;
        }
        Ok(Completed::FolderAppReviews(vault, collection, entries, labels, next)) => {
            set_controls(window, true);
            if current_app_review(
                window,
                vault,
                vault_cli::app_review::Scope::AdministratorChoice,
            ) {
                status(window, "");
                match dialogs::show_folder_app_reviews(
                    window, vault, &entries, &labels, collection, next,
                ) {
                    Ok(action)
                        if current_app_review(
                            window,
                            vault,
                            vault_cli::app_review::Scope::AdministratorChoice,
                        ) =>
                    {
                        match action {
                            dialogs::AppReviewListAction::Refresh => {
                                list_folder_app_reviews(window, vault, collection, None)
                            }
                            dialogs::AppReviewListAction::More(after) => {
                                list_folder_app_reviews(window, vault, collection, Some(after))
                            }
                            dialogs::AppReviewListAction::CopyDetails => status(
                                window,
                                home::tr(
                                    "Request details copied for your vault administrator.",
                                    "Se copiaron los datos de la solicitud para el administrador de la bóveda.",
                                ),
                            ),
                            dialogs::AppReviewListAction::Close => {}
                        }
                    }
                    Ok(_) => (),
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::AppReviewDraft(vault, scope, draft)) => {
            set_controls(window, true);
            if current_app_review(window, vault, scope) {
                status(window, "");
                match dialogs::review_app_draft(window, &draft) {
                    Ok(true) if current_app_review(window, vault, scope) => status(
                        window,
                        if dialogs::copy_public_text(window, &draft) {
                            home::tr(
                                "Approval request copied. Share it with your vault administrator.",
                                "Se copió la solicitud de autorización. Compártela con el administrador de la bóveda.",
                            )
                        } else {
                            home::tr(
                                "Could not copy the approval request.",
                                "No se pudo copiar la solicitud de autorización.",
                            )
                        },
                    ),
                    Ok(_) => {}
                    Err(reason) => status(window, reason),
                }
            }
            return;
        }
        Ok(Completed::Profiles {
            request,
            metadata,
            page,
            picker,
        }) => {
            let applied = show_profiles(window, request, metadata, page);
            set_controls(window, true);
            if applied && let Some(picker) = picker {
                match picker {
                    ProfilePicker::Change(_)
                        if !PROFILE_PAGE.with_borrow(|current| {
                            current.as_ref().is_some_and(AppPage::needs_choice)
                        }) =>
                    {
                        status(
                            window,
                            home::tr(
                                "No other approved app is available for this file.",
                                "No hay otro programa autorizado para este archivo.",
                            ),
                        );
                    }
                    ProfilePicker::ResumeEdit
                        if selected_profile(window, (request.vault, request.resource))
                            .is_some_and(|entry| entry.edit_granted) =>
                    {
                        choose_edit_source(window);
                    }
                    ProfilePicker::ResumeEdit
                        if !PROFILE_PAGE.with(|current| {
                            current.borrow().as_ref().is_some_and(AppPage::needs_choice)
                        }) =>
                    {
                        status(
                            window,
                            home::tr(
                                "No approved editing app is available for this file.",
                                "Ningún programa tiene autorización para editar este archivo.",
                            ),
                        );
                    }
                    _ => choose_profile(window, picker),
                }
            }
            return;
        }
        Ok(Completed::WorkspaceHandoffProfiles {
            source,
            subject,
            page,
        }) => {
            status(window, "");
            set_controls(window, true);
            show_workspace_handoff(window, source, subject, page);
            return;
        }
        Ok(Completed::SharedProfiles {
            request,
            page,
            choose_app,
        }) => {
            set_controls(window, true);
            if resource_scope(window) != Some((request.vault, request.resource)) {
                return;
            }
            if page.entries.is_empty() {
                status(
                    window,
                    home::tr(
                        "No approved app is available for this shared file.",
                        "No hay un programa autorizado para este archivo compartido.",
                    ),
                );
                return;
            }
            if !choose_app && request.after.is_none() && !page.more && page.entries.len() == 1 {
                open_shared_with_profile(window, request, &page.entries[0]);
                return;
            }
            use dialogs::SharedAppChoice;
            let choice = dialogs::choose_shared_app(window, &page);
            if resource_scope(window) != Some((request.vault, request.resource)) {
                return;
            }
            match choice {
                Ok(Some(SharedAppChoice::Profile(profile))) => {
                    if let Some(entry) = page.entries.iter().find(|entry| entry.profile == profile)
                    {
                        open_shared_with_profile(window, request, entry);
                    }
                }
                Ok(Some(SharedAppChoice::NextPage)) => browse_shared_profiles(
                    window,
                    profiles::Request {
                        after: page.entries.last().map(|entry| entry.profile),
                        ..request
                    },
                    choose_app,
                ),
                Ok(None) => status(window, ""),
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::SharedFiles {
            request,
            origin,
            ticket,
            page,
        }) => {
            let vault = request.vault;
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) != origin {
                return;
            }
            if Some(vault) != origin {
                set_resource(window, None);
                set_label(
                    window,
                    VAULT_FIELD,
                    &format!("{:032x}", u128::from_be_bytes(vault.0)),
                );
            }
            status(window, "");
            use dialogs::SharedFileChoice;
            let choice = dialogs::choose_shared_file(window, &page, || {
                // SAFETY: The modal file list may outlive a launcher that was closed by a message.
                (unsafe { IsWindow(window) }) != 0
                    && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault)
                    && REQUEST.with_borrow(Option::is_none)
                    && vault_cli::check_shared_browse_page(
                        request,
                        ticket,
                        &page,
                        Instant::now() + Duration::from_millis(400),
                    )
            });
            // SAFETY: The modal file list can pump messages that close the launcher.
            if (unsafe { IsWindow(window) }) == 0 {
                return;
            }
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
                return;
            }
            match choice {
                Ok(
                    action @ (SharedFileChoice::File(resource)
                    | SharedFileChoice::ChooseApp(resource)),
                ) => {
                    set_resource(window, Some(resource));
                    browse_shared_profiles(
                        window,
                        profiles::Request {
                            vault,
                            resource,
                            after: None,
                        },
                        matches!(action, SharedFileChoice::ChooseApp(_)),
                    );
                }
                Ok(SharedFileChoice::NextPage) => browse_shared_files(
                    window,
                    resources::Request {
                        vault,
                        after: page.entries.last().map(|entry| entry.resource),
                    },
                    Some(ticket),
                ),
                Ok(SharedFileChoice::Disconnect | SharedFileChoice::Close) => run_request(
                    window,
                    "Disconnecting from the shared browse…",
                    move || {
                        vault_cli::disconnect_shared_browse(vault, ticket)?;
                        Ok(Completed::SharedBrowseDisconnected(vault))
                    },
                ),
                Ok(SharedFileChoice::Expired) => status(
                    window,
                    "Shared file access could not be confirmed. Reconnect to verify the host and your key again.",
                ),
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::SharedBrowseDisconnected(vault)) => {
            if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                status(window, "Disconnected from the shared browse.");
            }
        }
        Ok(Completed::Export { vault, receipt }) => {
            status(window, "");
            EXPORT_RECEIPT.with(|latest| latest.replace(Some((vault, receipt))));
            let message = match receipt.state {
                export::State::Pending => "Export pending. Review the separate hardware prompt.",
                export::State::Exported => {
                    "Export confirmed. The copy is outside vault protection."
                }
                export::State::Declined => "Export approval ended without release.",
                export::State::Failed => "The service could not complete the export.",
                export::State::Unconfirmed => {
                    "Export outcome unconfirmed. Check the original receipt."
                }
            };
            set_label(
                window,
                EXPORT_STATUS_LABEL,
                &format!(
                    "{message}\nVault {:032x}\nTicket {:032x}",
                    u128::from_be_bytes(vault.0),
                    u128::from_be_bytes(receipt.ticket.0),
                ),
            );
        }
        Ok(Completed::MigrationReview { mut folder, review }) => {
            status(window, "");
            let result = (|| {
                if let MigrationReview::Inventory {
                    permissions: Some(report),
                    ..
                } = &review
                {
                    dialogs::show_permission_report(window, report)?;
                }
                show_migration_review(window, &review)
            })();
            set_controls(window, true);
            match result {
                Ok(MigrationAction::Open) => {
                    folder.presentation = FolderPresentation::OpenInExplorer;
                    request_folder_view(window, folder);
                }
                Ok(MigrationAction::Shortcut) => create_migration_shortcut(window, folder),
                Ok(MigrationAction::AnotherFolder) => {
                    if read_id(window, VAULT_FIELD).map(VaultId) == Some(folder.vault) {
                        open_collection_setup(window, SetupKind::PendingFolderMigrations);
                    }
                }
                Ok(MigrationAction::RefreshStatus) => request_migration_review(window, folder),
                Ok(MigrationAction::Start) => select_migration_source(window, folder, true),
                Ok(MigrationAction::Rescan) => {
                    if let MigrationReview::InventoryBlocked { source, .. } = review {
                        scan_migration_source(window, folder, source);
                    }
                }
                Ok(MigrationAction::RetryReadiness) => {
                    if let MigrationReview::ReadinessBlocked {
                        source, reviewed, ..
                    } = review
                    {
                        submit_migration(window, folder, source, reviewed);
                    }
                }
                Ok(MigrationAction::Resume) => {
                    if let MigrationReview::Resume { source, .. } = review {
                        if let Some(path) = source.resume_path() {
                            submit_migration(window, folder, path, None);
                        } else {
                            select_migration_source(window, folder, false);
                        }
                    }
                }
                Ok(MigrationAction::Continue) => {
                    if let MigrationReview::Inventory {
                        source, summary, ..
                    } = review
                    {
                        submit_migration(window, folder, source, Some(summary));
                    }
                }
                Ok(MigrationAction::ReviewPermissions) => {
                    if let MigrationReview::Inventory {
                        source, summary, ..
                    } = review
                    {
                        review_migration_permissions(window, folder, source, summary);
                    }
                }
                Ok(MigrationAction::ReviewSource) => {
                    review_migration_source(window, folder, review);
                }
                Ok(MigrationAction::BrowseOriginals) => {
                    if let MigrationReview::Verified { source, .. } = &review
                        && let Some(path) = source.original_location()
                    {
                        let path = path.to_owned();
                        run_request(
                            window,
                            crate::window::home::tr(
                                "Opening the original source folder…",
                                "Abriendo la carpeta de origen…",
                            ),
                            move || {
                                open_original_folder(&path)?;
                                Ok(Completed::OriginalFolderOpened)
                            },
                        );
                    }
                }
                Ok(MigrationAction::Close) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::MigrationShortcut(folder, path)) => {
            const OPEN: i32 = 1200;
            const SHOW: i32 = 1201;
            let content = format!(
                "{}\n\n{}",
                path.display(),
                home::tr(
                    "Open the shortcut in Explorer to request the protected view. Original files remain outside vault protection.",
                    "Abre el acceso directo en el Explorador para solicitar la vista protegida. La bóveda no protege los archivos originales.",
                )
            );
            let next = dialogs::task_dialog(
                window,
                localized_wide!(
                    "Mexasafe · Folder migration",
                    "Mexasafe · Migración de carpeta"
                ),
                localized_wide!("Explorer shortcut created", "Acceso directo creado"),
                &content,
                &[
                    dialogs::task_button(
                        OPEN,
                        localized_wide!("Open protected view", "Abrir vista protegida"),
                    ),
                    dialogs::task_button(
                        SHOW,
                        localized_wide!(
                            "Show shortcut in Explorer",
                            "Ver acceso directo en el Explorador"
                        ),
                    ),
                ],
                true,
            );
            set_controls(window, true);
            match next {
                Ok(OPEN) => request_folder_view(window, folder),
                Ok(SHOW) => start_request(window, move || {
                    let result = reveal(&path);
                    Ok(Completed::ShortcutShown(path, result))
                }),
                Ok(_) => status(
                    window,
                    crate::window::home::tr(
                        "Explorer shortcut created.",
                        "Se creó el acceso directo en el Explorador.",
                    ),
                ),
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::FileShortcut(path)) => {
            const SHOW: i32 = 1201;
            let detail = localized_format!(
                "{}\n\nOpen this shortcut in Explorer to check for approved apps. Opening the file in a protected app requires fresh hardware-key approval.",
                "{}\n\nAbre este acceso directo en el Explorador para consultar los programas autorizados. Para abrir el archivo en un programa protegido debes volver a aprobarlo con tu llave.",
                path.display(),
            );
            let next = dialogs::task_dialog(
                window,
                localized_wide!(
                    "Mexasafe · Protected file shortcut created",
                    "Mexasafe · Acceso directo a archivo protegido creado"
                ),
                localized_wide!(
                    "Protected file shortcut created",
                    "Se creó el acceso directo al archivo protegido"
                ),
                &detail,
                &[dialogs::task_button(
                    SHOW,
                    localized_wide!(
                        "Show shortcut in Explorer",
                        "Ver acceso directo en el Explorador"
                    ),
                )],
                true,
            );
            set_controls(window, true);
            match next {
                Ok(SHOW) => start_request(window, move || {
                    let result = reveal(&path);
                    Ok(Completed::ShortcutShown(path, result))
                }),
                Ok(_) => status(
                    window,
                    crate::window::home::tr(
                        "Explorer shortcut created.",
                        "Se creó el acceso directo en el Explorador.",
                    ),
                ),
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::ExplorerOpened) => status(
            window,
            home::tr(
                "Opened Mexasafe in File Explorer.",
                "Se abrió Mexasafe en el Explorador de archivos.",
            ),
        ),
        Ok(Completed::OriginalFolderOpened) => status(
            window,
            home::tr(
                "Opened the original source folder. Files there remain outside vault protection.",
                "Se abrió la carpeta de origen. La bóveda no protege los archivos de esa carpeta.",
            ),
        ),
        Ok(Completed::ShortcutShown(path, result)) => {
            set_controls(window, true);
            match result {
                Ok(()) => status(
                    window,
                    home::tr(
                        "Explorer selected the shortcut.",
                        "El Explorador seleccionó el acceso directo.",
                    ),
                ),
                Err(reason) => {
                    let content = format!("{reason}\n\n{}", path.display());
                    let _ = dialogs::task_dialog(
                        window,
                        localized_wide!(
                            "Mexasafe · Shortcut location",
                            "Mexasafe · Ubicación del acceso directo"
                        ),
                        localized_wide!("Shortcut location", "Ubicación del acceso directo"),
                        &content,
                        &[],
                        true,
                    );
                }
            }
            return;
        }
        Ok(Completed::Sharing {
            receipt,
            owner_scope,
        }) => {
            status(window, "");
            let next = sharing::show_receipt(window, &receipt, owner_scope);
            set_controls(window, true);
            match next {
                Ok(Some(request)) => submit_share(window, request, owner_scope),
                Ok(None) => {}
                Err(reason) => status(
                    window,
                    &format!(
                        "{reason} Sharing code {:032x}",
                        u128::from_be_bytes(receipt.ticket.0)
                    ),
                ),
            }
            return;
        }
        Ok(Completed::Hosting { vault, file, state }) => {
            set_controls(window, true);
            if resource_scope(window) != Some((vault, file)) {
                return;
            }
            status(window, sharing::hosting_status(state));
            let choice = sharing::show_hosting(window, vault, file, state);
            // SAFETY: Check the live owner after the native review returns.
            if (unsafe { IsWindow(window) }) == 0
                || resource_scope(window) != Some((vault, file))
                || REQUEST.with_borrow(Option::is_some)
            {
                return;
            }
            match choice {
                Ok(Some(action)) => request_hosting(window, vault, file, action),
                Ok(None) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::KeyAssociated(scope)) => {
            status(
                window,
                crate::window::home::tr(
                    "Security key linked. Open a protected file to request access.",
                    "Llave vinculada. Abre un archivo protegido para solicitar acceso.",
                ),
            );
            set_controls(window, true);
            if let Some(resource) = scope.resume_file {
                resume_after_association(window, scope.vault, resource);
            } else if let Some(folder) = scope.resume_folder
                && read_id(window, VAULT_FIELD).map(VaultId) == Some(scope.vault)
            {
                match folder {
                    FolderReconnect::Migrated(folder) => {
                        request_folder_view(window, folder.launch())
                    }
                    FolderReconnect::VaultFiles(explorer) => {
                        close_locked_page(window);
                        let destination = if explorer {
                            VaultUnlock::Explorer
                        } else {
                            VaultUnlock::Desktop
                        };
                        unlock_scope(window, scope.vault, destination);
                    }
                }
            } else if scope.replacement.is_some()
                && read_id(window, VAULT_FIELD).map(VaultId) == Some(scope.vault)
            {
                close_locked_page(window);
                if dashboard_visible() {
                    load_dashboard_policy(window);
                } else {
                    unlock_vault_file_names(window, scope.vault);
                }
            } else if scope.local_setup
                && read_id(window, VAULT_FIELD).map(VaultId) == Some(scope.vault)
            {
                if dashboard_visible() {
                    load_dashboard_policy(window);
                    return;
                }
                list_setup_collections(
                    window,
                    SetupRequest {
                        vault: scope.vault,
                        after: None,
                        kind: SetupKind::FirstFile,
                    },
                    CollectionSetupEntry::OfferRecovery,
                );
            }
            return;
        }
        Ok(Completed::KeyMonitoring(vault, monitoring)) => {
            status(window, "");
            set_controls(window, true);
            show_security_keys(window, Some(vault), Some(monitoring));
            return;
        }
        Ok(Completed::ConnectedKeys(scope, keys)) => {
            status(window, "");
            set_controls(window, true);
            if (scope.resume_folder.is_some() || scope.local_setup)
                && let Ok([key]) = keys.as_deref()
            {
                associate_selected_key(window, scope, key.instance.clone());
                return;
            }
            match enrollment::choose_device(window, keys) {
                Ok(Some(enrollment::DeviceChoice::Rescan)) => select_connected_key(window, scope),
                Ok(Some(enrollment::DeviceChoice::Associate(instance))) => {
                    associate_selected_key(window, scope, instance);
                }
                Ok(None) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::Enrollment {
            receipt,
            vault,
            local_setup,
        }) => {
            status(window, "");
            if local_setup
                && dashboard_visible()
                && let Some(vault) = vault
                && read_id(window, VAULT_FIELD) == Some(vault.0)
                && matches!(
                    receipt.state,
                    vault_protocol::broker::enrollment::State::ReadyToAssociate(_)
                )
            {
                set_controls(window, true);
                select_connected_key(window, KeyAssociationScope::setup(vault));
                return;
            }
            let next = enrollment::show_receipt(window, &receipt, vault);
            set_controls(window, true);
            match next {
                Ok(Some(enrollment::Action::SelectDevice { vault, assisted })) if local_setup => {
                    if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                        select_connected_key(
                            window,
                            KeyAssociationScope {
                                vault,
                                resume_file: None,
                                resume_folder: None,
                                assisted,
                                replacement: None,
                                local_setup: true,
                            },
                        );
                    }
                }
                Ok(Some(enrollment::Action::Check { ticket, vault })) if local_setup => {
                    check_enrollment(window, ticket, vault, true);
                }
                Ok(Some(action)) => submit_security_key_action(window, action),
                Ok(None) => {}
                Err(reason) => {
                    let (label, id) = match receipt.state {
                        vault_protocol::broker::enrollment::State::Committed(record)
                        | vault_protocol::broker::enrollment::State::ReadyToAssociate(record) => {
                            ("Key ID", record)
                        }
                        _ => ("Setup request number", receipt.ticket.0),
                    };
                    status(
                        window,
                        &format!("{reason} {label} {:032x}", u128::from_be_bytes(id)),
                    );
                }
            }
            // The first committed key may let the service show this account's policy.
            if ENROLLMENT_NEEDED.get()
                && matches!(
                    receipt.state,
                    vault_protocol::broker::enrollment::State::Committed(_)
                )
                && REQUEST.with_borrow(Option::is_none)
            {
                load_dashboard_policy(window);
            }
            return;
        }
        Ok(Completed::FileAction(kind, receipt, vault)) => {
            status(window, "");
            let next = file_actions::show_receipt(window, kind, &receipt, vault);
            set_controls(window, true);
            match next {
                Ok(Some(action)) => submit_file_action(window, action),
                Ok(None) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::Recovery {
            scope,
            result,
            already_locked,
        }) => {
            status(window, "");
            let next = recovery::show_result(window, scope, result, already_locked);
            set_controls(window, true);
            match next {
                Ok(Some(action)) => submit_recovery(window, action),
                Ok(None) => {}
                Err(reason) => status(
                    window,
                    &format!("{reason} Open Security keys to check key setup status."),
                ),
            }
            return;
        }
        Ok(Completed::DedicatedSetup {
            scope,
            state,
            choose_recovery_package,
        }) => {
            status(window, "");
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault) {
                return;
            }
            if choose_recovery_package && state == import::State::NoSetupRecord {
                submit_dedicated_setup(window, scope);
                return;
            }
            if matches!(state, import::State::Committed(_)) && dashboard_visible() {
                home::navigate(window, HOME);
                load_dashboard_policy(window);
                return;
            }
            let action = first_import::show_dedicated_result(window, state);
            // SAFETY: The modal dialog can process messages that close its owner.
            if unsafe { IsWindow(window) } == 0
                || read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault)
            {
                return;
            }
            match action {
                Ok(first_import::DedicatedAction::Create) => submit_dedicated_setup(window, scope),
                Ok(first_import::DedicatedAction::Check) => {
                    check_dedicated_setup(window, scope, false)
                }
                Ok(first_import::DedicatedAction::ImportFirstFile) => {
                    submit_first_import(window, scope, None)
                }
                Ok(first_import::DedicatedAction::OpenExplorer) => {
                    close_locked_page(window);
                    open_mexasafe_explorer(window, None);
                }
                Ok(first_import::DedicatedAction::Close) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::FirstImport {
            scope,
            state,
            source,
        }) => {
            status(window, "");
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault) {
                set_controls(window, true);
                return;
            }
            let next = first_import::show_result(window, state);
            set_controls(window, true);
            if read_id(window, VAULT_FIELD).map(VaultId) != Some(scope.vault) {
                return;
            }
            match next {
                Ok(first_import::Action::Import) => submit_first_import(window, scope, None),
                Ok(first_import::Action::ChoosePackage) => {
                    submit_first_import(window, scope, source)
                }
                Ok(first_import::Action::Check) => check_first_import(window, scope),
                Ok(first_import::Action::OpenExplorer) => {
                    close_locked_page(window);
                    open_mexasafe_explorer(window, None);
                }
                Ok(first_import::Action::Close) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Ok(Completed::FileCopies(receipt)) => {
            status(window, "");
            let vault = receipt.vault;
            let next = file_copy::show_result(window, receipt);
            set_controls(window, true);
            match next {
                Ok(file_copy::Action::Check(ticket, source)) => {
                    check_copy_status(window, vault, ticket, source)
                }
                Ok(file_copy::Action::UseFile(resource)) => {
                    if read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
                        set_resource(window, Some(resource));
                        browse_profiles(window, false);
                    }
                }
                Ok(file_copy::Action::Close) => {}
                Err(reason) => status(window, reason),
            }
            return;
        }
        Err(reason) => status(window, reason),
    }
    set_controls(window, true);
}

fn monitor_open(
    window: HWND,
    receipt: OpenReceipt,
    subject: OpenSubject,
    slot: OpenMonitorSlot,
    description: String,
) {
    if matches!(slot, OpenMonitorSlot::Primary) {
        appearance::update_revocation(window, None);
    }
    let (label, cancel_button) = slot.controls();
    let shared = matches!(subject, OpenSubject::SharedFile(..));
    if matches!(slot, OpenMonitorSlot::Handoff) {
        set_label(
            window,
            cancel_button,
            home::tr("Cancel switch", "Cancelar cambio"),
        );
    } else {
        set_label(
            window,
            cancel_button,
            if shared {
                home::tr("Disconnect", "Desconectar")
            } else {
                home::tr("Cancel request", "Cancelar solicitud")
            },
        );
    }
    slot.monitor().with(|monitor| monitor.take());
    enable_workspace_handoff(window, false);
    enable_cancel(window, slot, false);
    show_open_status(
        window,
        slot,
        &description,
        home::tr("Open request pending.", "Solicitud de apertura pendiente."),
    );
    // SAFETY: the timer sends messages on the window's existing UI thread.
    if unsafe { SetTimer(window, OPEN_TIMER, 150, None) } == 0 {
        set_label(
            window,
            label,
            home::tr(
                "Could not monitor the protected session.",
                "No se pudo supervisar la sesión protegida.",
            ),
        );
        return;
    }
    let (send, receive) = mpsc::sync_channel(1);
    let (control, commands) = mpsc::sync_channel(1);
    if thread::Builder::new()
        .name("mexasafe-open-status".into())
        .spawn(move || {
            const MAX_STATUS_FAILURES: u8 = 3;
            let mut consecutive_failures = 0;
            let detailed = matches!(
                subject,
                OpenSubject::File { .. }
                    | OpenSubject::Folder(..)
                    | OpenSubject::VaultFiles(..)
                    | OpenSubject::MigratedFolder(_)
            );
            loop {
                let (update, done) = match inspect_open_receipt(receipt, detailed) {
                    Ok(open) => {
                        consecutive_failures = 0;
                        (OpenUpdate::State(Ok(open)), open.state.is_terminal())
                    }
                    Err(OpenStatusError::ReceiptDenied) => (OpenUpdate::ReceiptDenied, true),
                    Err(OpenStatusError::UnverifiedRelease) => (
                        OpenUpdate::State(Err(ServiceStatusError::UnverifiedRelease.message())),
                        true,
                    ),
                    Err(OpenStatusError::Unavailable) => {
                        consecutive_failures += 1;
                        if consecutive_failures < MAX_STATUS_FAILURES {
                            (OpenUpdate::Retrying, false)
                        } else {
                            (
                                OpenUpdate::State(Err(
                                    "The service could not confirm the session status.",
                                )),
                                true,
                            )
                        }
                    }
                };
                if send.send(update).is_err() || done {
                    break;
                }
                match commands.recv_timeout(Duration::from_secs(1)) {
                    Ok(command) => {
                        let update = match command {
                            OpenControl::Cancel => OpenUpdate::Cancellation(cancel_open(receipt)),
                            OpenControl::Lock => OpenUpdate::Lock(lock_open(receipt)),
                        };
                        if send.send(update).is_err() {
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .is_err()
    {
        stop_open_timer_if_idle(window);
        set_label(
            window,
            label,
            home::tr(
                "Could not monitor the protected session.",
                "No se pudo supervisar la sesión protegida.",
            ),
        );
        return;
    }
    slot.monitor().with(|monitor| {
        monitor.replace(Some(OpenMonitor {
            receipt,
            subject,
            description,
            last_save: None,
            can_handoff: false,
            updates: receive,
            control,
            can_cancel: true,
            can_lock: false,
            control_pending: None,
            canceled: false,
            locked: false,
            released: false,
            releasing: false,
            was_active: false,
            active_observed_at: None,
            save_block_reported: false,
            explorer_opened: false,
        }))
    });
    enable_cancel(window, slot, true);
    update_session_details_button(window);
    update_dashboard_controls(window);
}

fn control_open(window: HWND, slot: OpenMonitorSlot) {
    control_scoped_open(window, slot, None);
}

fn control_scoped_open(window: HWND, slot: OpenMonitorSlot, expected: Option<OpenReceipt>) {
    let request = slot.monitor().with(|monitor| {
        let mut state = monitor.borrow_mut();
        let monitor = state.as_mut()?;
        if expected.is_some_and(|receipt| receipt != monitor.receipt || !monitor.can_lock) {
            return None;
        }
        let command = if monitor.can_lock {
            OpenControl::Lock
        } else if monitor.can_cancel {
            OpenControl::Cancel
        } else {
            return None;
        };
        if monitor.control_pending.is_some() || monitor.control.try_send(command).is_err() {
            return None;
        }
        monitor.control_pending = Some(command);
        monitor.can_handoff = false;
        Some((command, monitor.subject, monitor.description.clone()))
    });
    if let Some((command, subject, description)) = request {
        enable_cancel(window, slot, false);
        enable_workspace_handoff(window, REQUEST.with(|request| request.borrow().is_none()));
        show_open_status(
            window,
            slot,
            &description,
            match (command, subject) {
                (OpenControl::Lock, _) => home::tr(
                    "Locking protected session…",
                    "Bloqueando la sesión protegida…",
                ),
                (OpenControl::Cancel, OpenSubject::SharedFile(..)) => home::tr(
                    "Disconnecting the shared view…",
                    "Desconectando la vista compartida…",
                ),
                (OpenControl::Cancel, _) => home::tr(
                    "Canceling the pending request…",
                    "Cancelando la solicitud pendiente…",
                ),
            },
        );
    }
    update_session_details_button(window);
}

fn active_session_receipt(window: HWND) -> Option<OpenReceipt> {
    if LOCKED_PAGE.with_borrow(Option::is_some) || SERVICE_PAGE.with_borrow(Option::is_some) {
        return None;
    }
    let vault = read_id(window, VAULT_FIELD).map(VaultId)?;
    OPEN_MONITOR.with_borrow(|monitor| {
        let monitor = monitor.as_ref()?;
        if !matches!(monitor.subject, OpenSubject::File { vault: current, mode: Some(_), .. } if current == vault)
            || monitor.control_pending.is_some()
            || !monitor.can_lock
            || monitor.active_observed_at?.elapsed() > Duration::from_secs(3)
        {
            return None;
        }
        Some(monitor.receipt)
    })
}

fn update_session_details_button(window: HWND) {
    if LOCKED_PAGE.with_borrow(Option::is_some) || SERVICE_PAGE.with_borrow(Option::is_some) {
        return;
    }
    let visible = active_session_receipt(window).is_some();
    // SAFETY: The session details button belongs to the live launcher.
    unsafe {
        let button = GetDlgItem(window, i32::from(SESSION_DETAILS));
        EnableWindow(
            button,
            i32::from(visible && REQUEST.with_borrow(Option::is_none)),
        );
        ShowWindow(button, if visible { SW_SHOWNA } else { SW_HIDE });
    }
}

fn show_current_session(window: HWND) {
    let Some(receipt) = active_session_receipt(window) else {
        status(
            window,
            "The current protected session could not be confirmed.",
        );
        return;
    };
    let active = || active_session_receipt(window) == Some(receipt);
    match dialogs::show_active_session(window, None, active) {
        Some(dialogs::ActiveSessionAction::Lock) if active() => {
            control_scoped_open(window, OpenMonitorSlot::Primary, Some(receipt));
        }
        Some(dialogs::ActiveSessionAction::OpenVault) if active() => browse(window, false),
        _ => {}
    }
}

fn enable_cancel(window: HWND, slot: OpenMonitorSlot, enabled: bool) {
    // SAFETY: the button is a child of the live desktop window.
    unsafe {
        let button = GetDlgItem(window, i32::from(slot.controls().1));
        EnableWindow(button, i32::from(enabled));
        ShowWindow(button, if enabled { SW_SHOWNA } else { SW_HIDE });
    }
}

fn stop_open_timer_if_idle(window: HWND) {
    if OPEN_MONITOR.with(|monitor| monitor.borrow().is_none())
        && HANDOFF_MONITOR.with(|monitor| monitor.borrow().is_none())
    {
        // SAFETY: The timer belongs to the live desktop window.
        unsafe { KillTimer(window, OPEN_TIMER) };
    }
}

fn poll_open(window: HWND, slot: OpenMonitorSlot) {
    let update = slot.monitor().with(|monitor| {
        let mut state = monitor.borrow_mut();
        let monitor = state.as_mut()?;
        let update = match monitor.updates.try_recv() {
            Ok(update) => update,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                OpenUpdate::State(Err("The service could not confirm the session status."))
            }
        };
        let service_check = matches!(update, OpenUpdate::State(Err(_)));
        let unconfirmed =
            service_check || matches!(update, OpenUpdate::Retrying | OpenUpdate::ReceiptDenied);
        let (reported_state, handoff_resource, reduced_desktop_protection, unencrypted_profile) =
            match update {
                OpenUpdate::State(Ok(open)) => {
                    monitor.last_save = open.last_save.or(monitor.last_save);
                    (
                        Some(open.state),
                        open.handoff_resource,
                        open.reduced_desktop_protection,
                        open.unencrypted_companion_profile,
                    )
                }
                _ => (None, None, false, false),
            };
        if let Some(state) = reported_state {
            monitor.active_observed_at = dialogs::active_session_state(state).then(Instant::now);
        } else if unconfirmed {
            monitor.active_observed_at = None;
        }
        let (message, done) = monitor.apply(update);
        let message = match message {
            "The service could not confirm the session status." => home::tr(
                message,
                "El servicio no pudo confirmar el estado de la sesión.",
            ),
            FOLDER_RETURNED | FOLDER_RETURNING => home::translate(STATUS_LABEL, message),
            _ => message,
        };
        monitor.was_active |= monitor.can_lock;
        let notice = match reported_state {
            Some(OpenState::Revoking) if !monitor.was_active || monitor.canceled => Some(None),
            Some(state) => Some(Some(state)),
            None if unconfirmed => Some(None),
            None => None,
        };
        let mut show_save_block = false;
        if let Some(state) = reported_state {
            if state != OpenState::SaveBlockedByProtection {
                monitor.save_block_reported = false;
            } else if !monitor.save_block_reported && !SERVICE_DIALOG.get() {
                monitor.save_block_reported = true;
                show_save_block = true;
            }
        }
        let open_explorer = reported_state == Some(OpenState::Active)
            && matches!(
                monitor.subject,
                OpenSubject::MigratedFolder(MigratedFolderShortcut {
                    presentation: FolderPresentation::OpenInExplorer,
                    ..
                })
            )
            && !monitor.explorer_opened
            && REQUEST.with_borrow(Option::is_none);
        monitor.explorer_opened |= open_explorer;
        let mut description = if unencrypted_profile {
            format!(
                "{} · {}",
                home::tr(
                    appearance::HOME_PROFILE_STATUS,
                    "Perfil de Windows Home fuera del cifrado de Mexasafe"
                ),
                monitor.description
            )
        } else {
            monitor.description.clone()
        };
        if reduced_desktop_protection {
            description.push_str(home::tr(" · Reduced protection", " · Protección reducida"));
        }
        Some((
            monitor.receipt,
            monitor.subject,
            description,
            message,
            done,
            (monitor.can_cancel || monitor.can_lock) && monitor.control_pending.is_none(),
            monitor.can_lock,
            service_check,
            unconfirmed,
            reported_state,
            handoff_resource,
            show_save_block,
            monitor.last_save.is_some(),
            notice,
            open_explorer,
        ))
    });
    let Some((
        receipt,
        subject,
        description,
        message,
        done,
        cancellable,
        lockable,
        service_check,
        unconfirmed,
        reported_state,
        handoff_resource,
        show_save_block,
        confirmed_save,
        notice,
        open_explorer,
    )) = update
    else {
        return;
    };
    if matches!(slot, OpenMonitorSlot::Primary)
        && matches!(subject, OpenSubject::File { mode: Some(_), .. })
        && let Some(notice) = notice
    {
        appearance::update_revocation(window, notice);
    }
    if confirmed_save {
        let confirmed = if matches!(
            reported_state,
            Some(
                OpenState::SaveUnconfirmed
                    | OpenState::SaveBusy
                    | OpenState::UnsavedChangesDiscarded
                    | OpenState::KeyRemovedWithUnsavedChanges
                    | OpenState::ShareAccessRevokedWithUnsavedChanges
            )
        ) || unconfirmed
        {
            home::tr(
                "Earlier vault save confirmed",
                "Se confirmó un guardado anterior en la bóveda",
            )
        } else {
            home::tr(
                "Vault save confirmed",
                "Se confirmó el guardado en la bóveda",
            )
        };
        show_open_status(
            window,
            slot,
            &format!("{description} · {confirmed}"),
            message,
        );
    } else {
        show_open_status(window, slot, &description, message);
    }
    if cancellable {
        set_label(
            window,
            slot.controls().1,
            if lockable {
                home::tr("Lock session", "Bloquear sesión")
            } else if matches!(subject, OpenSubject::SharedFile(..)) {
                home::tr("Disconnect", "Desconectar")
            } else {
                home::tr("Cancel request", "Cancelar solicitud")
            },
        );
    }
    // A protected folder locks with the vault: Lock now at the top does the same,
    // so the open-status button would only repeat it.
    let folder_lock = lockable && matches!(subject, OpenSubject::ProtectedFolder(..));
    enable_cancel(window, slot, cancellable && !folder_lock);
    if done {
        slot.monitor().with(|monitor| monitor.take());
        if matches!(slot, OpenMonitorSlot::Handoff) {
            enable_cancel(window, slot, false);
        }
        stop_open_timer_if_idle(window);
        if matches!(subject, OpenSubject::ProtectedFolder(..)) {
            let removed = matches!(
                reported_state,
                Some(OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges)
            );
            if removed {
                KEY_REMOVED.set(true);
            }
            if dashboard_visible() {
                status(
                    window,
                    if reported_state == Some(OpenState::KeyRemovedWithUnsavedChanges) {
                        home::tr(
                            "Security key removed, so the vault locked. Unsaved edits were discarded. Insert your key and choose Unlock.",
                            "Al retirar la llave se bloqueó la bóveda. Se descartaron los cambios sin guardar. Conecta la llave y elige Desbloquear.",
                        )
                    } else if removed {
                        home::tr(
                            "Security key removed, so the vault locked. Insert your key and choose Unlock.",
                            "Al retirar la llave se bloqueó la bóveda. Conecta la llave y elige Desbloquear.",
                        )
                    } else {
                        message
                    },
                );
            }
        }
    }
    update_session_details_button(window);
    update_dashboard_controls(window);
    enable_workspace_handoff(window, REQUEST.with(|request| request.borrow().is_none()));
    if let Some(
        state @ (OpenState::ShareAccessRevoked | OpenState::ShareAccessRevokedWithUnsavedChanges),
    ) = reported_state
    {
        dialogs::show_share_access_revoked(
            window,
            state == OpenState::ShareAccessRevokedWithUnsavedChanges,
        );
    }
    if service_check {
        check_service(window);
    }
    if open_explorer {
        if RETURN_EXPLORER_SCOPE.replace(false) {
            use std::io::Write;

            // The launching Explorer window reads one opaque routing ID from its pipe.
            let mut output = std::io::stdout().lock();
            match output
                .write_all(&receipt.session.0)
                .and_then(|()| output.flush())
            {
                Ok(()) => status(window, "Protected folder sent to File Explorer."),
                Err(_) => status(window, "The original File Explorer window is unavailable."),
            }
        } else {
            open_mexasafe_explorer(window, Some(receipt.session));
        }
    }
    if show_save_block {
        SERVICE_DIALOG.set(true);
        dialogs::show_save_protection(window, true, || {
            if !slot.monitor().with_borrow(|monitor| {
                monitor
                    .as_ref()
                    .is_some_and(|monitor| monitor.receipt == receipt)
            }) {
                return None;
            }
            vault_cli::inspect_open_receipt_before(
                receipt,
                false,
                Instant::now() + Duration::from_millis(900),
            )
            .ok()
            .map(|observation| observation.state)
        });
        SERVICE_DIALOG.set(false);
    }
    match (subject, reported_state) {
        (
            OpenSubject::Folder(vault, _)
            | OpenSubject::VaultFiles(vault, ..)
            | OpenSubject::MigratedFolder(MigratedFolderShortcut { vault, .. }),
            Some(state),
        ) if matches!(slot, OpenMonitorSlot::Primary)
            && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault)
            && state.folder_handoff().is_some() =>
        {
            if let (Some(resource), Some(kind)) = (handoff_resource, state.folder_handoff()) {
                queue_folder_handoff(
                    window,
                    PendingFolderHandoff {
                        vault,
                        resource,
                        kind,
                    },
                );
            }
        }
        (OpenSubject::Folder(vault, _), Some(OpenState::KeyMonitoringNeeded))
            if matches!(slot, OpenMonitorSlot::Primary)
                && REQUEST.with_borrow(Option::is_none)
                && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) =>
        {
            show_locked_page(window);
            status(
                window,
                "Connect your key and choose Manage vault → Security keys to associate it. Then unlock the vault again.",
            );
        }
        (
            OpenSubject::File {
                vault,
                resource,
                mode: Some(mode),
            },
            Some(OpenState::ApplicationChangeRequested),
        ) if matches!(slot, OpenMonitorSlot::Primary)
            && !metadata_mode(window)
            && REQUEST.with_borrow(Option::is_none)
            && resource_scope(window) == Some((vault, resource)) =>
        {
            reset_profiles(window);
            request_profile_page(
                window,
                profiles::Request {
                    vault,
                    resource,
                    after: None,
                },
                false,
                Some(ProfilePicker::Change(mode)),
            );
        }
        (
            OpenSubject::File { vault, .. }
            | OpenSubject::SharedFile(vault, _)
            | OpenSubject::Hosting(vault, _)
            | OpenSubject::Folder(vault, _)
            | OpenSubject::VaultFiles(vault, ..)
            | OpenSubject::MigratedFolder(MigratedFolderShortcut { vault, .. }),
            Some(state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges)),
        )
        | (
            OpenSubject::VaultFiles(vault, ..)
            | OpenSubject::MigratedFolder(MigratedFolderShortcut { vault, .. }),
            Some(state @ OpenState::KeyMonitoringNeeded),
        ) if !SERVICE_DIALOG.get()
            && REQUEST.with_borrow(Option::is_none)
            && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) =>
        {
            if state == OpenState::KeyMonitoringNeeded {
                status(
                    window,
                    home::tr(
                        "Reconnect your security key to continue.",
                        "Vuelve a conectar tu llave para continuar.",
                    ),
                );
            }
            SERVICE_DIALOG.set(true);
            let reconnect = enrollment::reconnect_for_access(window, state);
            SERVICE_DIALOG.set(false);
            match reconnect {
                Ok(Some(reconnect)) => {
                    let resume_file = match subject {
                        OpenSubject::File {
                            resource,
                            mode: Some(Mode::Edit),
                            ..
                        } => Some(resource),
                        _ => None,
                    };
                    let resume_folder = match subject {
                        OpenSubject::MigratedFolder(folder) => {
                            Some(FolderReconnect::Migrated(folder))
                        }
                        OpenSubject::VaultFiles(_, _, explorer) => {
                            Some(FolderReconnect::VaultFiles(explorer))
                        }
                        _ => None,
                    };
                    select_connected_key(
                        window,
                        KeyAssociationScope {
                            vault,
                            resume_file,
                            resume_folder,
                            assisted: matches!(reconnect, enrollment::Reconnect::Assisted),
                            replacement: None,
                            local_setup: false,
                        },
                    );
                }
                Ok(None) => {}
                Err(reason) => status(window, reason),
            }
        }
        (
            OpenSubject::File {
                vault, resource, ..
            },
            Some(OpenState::IntegrityFailed),
        ) => {
            show_integrity_options(window, vault, resource);
        }
        (OpenSubject::SharedFile(..), Some(OpenState::IntegrityFailed)) => {
            dialogs::show_integrity_failure(window, dialogs::IntegrityFailure::SharedFile);
        }
        (OpenSubject::SharedFile(vault, _), Some(OpenState::SharedHostUnavailable)) => {
            show_shared_disconnect(window, vault);
        }
        _ => {}
    }
}

impl OpenMonitor {
    fn apply(&mut self, update: OpenUpdate) -> (&'static str, bool) {
        match update {
            OpenUpdate::Retrying | OpenUpdate::ReceiptDenied => {
                self.can_handoff = false;
                self.can_cancel = false;
                self.can_lock = false;
                if matches!(update, OpenUpdate::Retrying) {
                    (
                        home::tr(
                            "Session status unconfirmed. Checking the original request again…",
                            "Estado de sesión sin confirmar. Consultando la solicitud original…",
                        ),
                        false,
                    )
                } else {
                    (
                        home::tr(
                            "The service could not verify this open receipt.",
                            "El servicio no pudo verificar este comprobante de apertura.",
                        ),
                        true,
                    )
                }
            }
            OpenUpdate::State(observation) => {
                let state = observation.map(|open| open.state);
                self.can_lock = matches!(
                    self.subject,
                    OpenSubject::File { .. } | OpenSubject::ProtectedFolder(..)
                ) && matches!(
                    state,
                    Ok(OpenState::Active
                        | OpenState::SavePaused
                        | OpenState::SaveBlockedByProtection
                        | OpenState::SaveBusy
                        | OpenState::Reverifying)
                );
                self.can_handoff = matches!(self.subject, OpenSubject::File { .. })
                    && self.can_lock
                    && state != Ok(OpenState::Reverifying)
                    && self.control_pending.is_none();
                let shared = matches!(self.subject, OpenSubject::SharedFile(..));
                self.can_cancel = matches!(
                    state,
                    Ok(OpenState::Pending
                        | OpenState::CheckingDirectory
                        | OpenState::ConnectingApplication)
                ) || (shared && state == Ok(OpenState::Active))
                    || (matches!(
                        self.subject,
                        OpenSubject::File { .. } | OpenSubject::SharedFile(..)
                    ) && state == Ok(OpenState::DeliveringDocument));
                let message = match state {
                    Ok(
                        OpenState::WorkspaceUnavailable | OpenState::Revoking | OpenState::Ended,
                    ) if self.released => FOLDER_RETURNED,
                    // The service tears the workspace down before it returns
                    // the files, so teardown during a return is its progress.
                    Ok(
                        OpenState::WorkspaceUnavailable | OpenState::Revoking | OpenState::Ended,
                    ) if self.releasing => FOLDER_RETURNING,
                    Ok(OpenState::DeliveringDocument)
                        if shared && self.control_pending.is_some() =>
                    {
                        home::tr(
                            "Disconnecting the shared view…",
                            "Desconectando la vista compartida…",
                        )
                    }
                    Ok(
                        OpenState::Pending
                        | OpenState::CheckingDirectory
                        | OpenState::ConnectingApplication
                        | OpenState::DeliveringDocument,
                    ) if self.control_pending == Some(OpenControl::Cancel) => home::tr(
                        "Canceling the pending request…",
                        "Cancelando la solicitud pendiente…",
                    ),
                    Ok(OpenState::Pending) => home::tr(
                        "Waiting for approval and the protected connection.",
                        "Esperando autorización y conexión protegida.",
                    ),
                    Ok(OpenState::CheckingDirectory) => home::tr(
                        "Checking directory access.",
                        "Verificando el acceso al directorio.",
                    ),
                    Ok(OpenState::ConnectingApplication) => {
                        if matches!(self.subject, OpenSubject::ProtectedFolder(..)) {
                            home::tr(
                                "Opening your folder. The first time, Mexasafe encrypts every file, which can take a while. Do not turn off this PC or unplug the key.",
                                "Abriendo tu carpeta. La primera vez, Mexasafe cifra cada archivo y puede tardar. No apagues el equipo ni desconectes la llave.",
                            )
                        } else {
                            home::tr(
                                "Waiting for the approved app to establish a protected connection.",
                                "Esperando a que el programa autorizado establezca una conexión protegida.",
                            )
                        }
                    }
                    Ok(OpenState::WorkspaceStorageFull) => home::tr(
                        "There is not enough disk space to open this file.",
                        "No hay espacio suficiente en el disco para abrir el archivo.",
                    ),
                    Ok(OpenState::KeyMonitoringNeeded) => enrollment::association_needed(),
                    Ok(OpenState::CheckpointUnavailable) => home::tr(
                        "No checkpoint is available for the current version. Choose Open saved version to continue.",
                        "Esta versión no tiene un punto de control. Elige Abrir versión guardada para continuar.",
                    ),
                    Ok(
                        state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges),
                    ) => enrollment::key_removed_message(state),
                    Ok(OpenState::HandoffSourceUnavailable) => home::tr(
                        "The source session or version is no longer available.",
                        "La sesión o versión de origen ya no está disponible.",
                    ),
                    Ok(OpenState::WorkspaceUnavailable) => home::tr(
                        "Mexasafe could not open this. Try again shortly. If a folder does not unlock, move any files left at its original location to another folder and unlock again.",
                        "Mexasafe no pudo abrirlo. Inténtalo en unos momentos. Si una carpeta no se desbloquea, mueve a otra carpeta los archivos que estén en su ubicación original y vuelve a desbloquear.",
                    ),
                    Ok(OpenState::ApplicationLaunchFailed) => home::tr(
                        "The approved app could not start in a protected session.",
                        "El programa autorizado no pudo iniciar una sesión protegida.",
                    ),
                    Ok(OpenState::ApplicationModuleUnavailable) => home::tr(
                        "The service could not verify a required app component.",
                        "El servicio no pudo verificar un componente necesario del programa.",
                    ),
                    Ok(OpenState::ApplicationDidNotConnect) => home::tr(
                        "The approved app did not establish a protected connection.",
                        "El programa autorizado no estableció una conexión protegida.",
                    ),
                    Ok(OpenState::Active) if shared && self.control_pending.is_some() => home::tr(
                        "Disconnecting the shared view…",
                        "Desconectando la vista compartida…",
                    ),
                    Ok(
                        OpenState::Active
                        | OpenState::SavePaused
                        | OpenState::SaveBlockedByProtection
                        | OpenState::SaveBusy
                        | OpenState::Reverifying,
                    ) if self.control_pending == Some(OpenControl::Lock) => home::tr(
                        "Locking protected session…",
                        "Bloqueando la sesión protegida…",
                    ),
                    Ok(OpenState::Active) if shared => home::tr(
                        "Shared file session active.",
                        "Sesión activa del archivo compartido.",
                    ),
                    Ok(OpenState::Active)
                        if matches!(self.subject, OpenSubject::ProtectedFolder(..)) =>
                    {
                        home::tr(
                            "Folder unlocked. Open it at its original location in File Explorer.",
                            "Carpeta desbloqueada. Ábrela en su ubicación original en el Explorador de archivos.",
                        )
                    }
                    Ok(OpenState::Active) if matches!(self.subject, OpenSubject::Hosting(..)) => {
                        sharing::hosting_status(OpenState::Active)
                    }
                    Ok(OpenState::Active) => {
                        home::tr("Protected session active.", "Sesión protegida activa.")
                    }
                    Ok(OpenState::SaveBlockedByProtection) => home::tr(
                        "Endpoint protection paused this save.",
                        "La protección del equipo detuvo este guardado.",
                    ),
                    Ok(OpenState::SaveUnconfirmed) => home::tr(
                        "Save outcome unconfirmed. Reopen the file to check the vault version.",
                        "Guardado sin confirmar. Vuelve a abrir el archivo para comprobar la versión en la bóveda.",
                    ),
                    Ok(OpenState::UnsavedChangesDiscarded) => home::tr(
                        "The protected session ended. Unsaved changes were discarded.",
                        "Terminó la sesión protegida. Se descartaron los cambios sin guardar.",
                    ),
                    Ok(OpenState::ShareAccessRevoked) => home::tr(
                        "The vault owner revoked access to this file.",
                        "El propietario de la bóveda retiró el acceso a este archivo.",
                    ),
                    Ok(OpenState::ShareAccessRevokedWithUnsavedChanges) => home::tr(
                        "The vault owner revoked file access. Unsaved changes were discarded.",
                        "El propietario de la bóveda retiró el acceso al archivo. Se descartaron los cambios sin guardar.",
                    ),
                    Ok(OpenState::SaveBusy) => home::tr(
                        "The vault is busy. Try saving again from the protected app.",
                        "La bóveda está ocupada. Vuelve a guardar desde el programa protegido.",
                    ),
                    Ok(OpenState::Reverifying) => home::tr(
                        "Verify with your security key to keep this file open.",
                        "Verifica tu identidad con la llave para mantener abierto este archivo.",
                    ),
                    Ok(OpenState::ReverificationEnded) => home::tr(
                        "Verification ended and access was revoked. Reopen the file to verify again.",
                        "Terminó la verificación y se retiró el acceso. Vuelve a abrir el archivo para verificar tu identidad.",
                    ),
                    Ok(OpenState::SavePaused) => home::tr(
                        "Save paused because storage is full or has reached its limit. The last saved version is available.",
                        "Se pausó el guardado por falta de espacio o por alcanzar el límite. La última versión guardada está disponible.",
                    ),
                    Ok(OpenState::Revoking) if self.canceled => home::tr(
                        "Open canceled. The service is cleaning up.",
                        "Apertura cancelada. El servicio está cerrando la sesión.",
                    ),
                    Ok(OpenState::Revoking) if matches!(self.subject, OpenSubject::File { .. }) => {
                        home::tr(
                            "Locking protected session. Access ended. Closing the protected app.",
                            "Bloqueando la sesión protegida. El acceso terminó. Cerrando el programa.",
                        )
                    }
                    Ok(OpenState::Revoking) => home::tr(
                        "Access ended. The service is cleaning up the session.",
                        "El acceso terminó. El servicio está cerrando la sesión.",
                    ),
                    Ok(OpenState::Ended) if shared && self.canceled => home::tr(
                        "Disconnected from the shared file.",
                        "Se desconectó el archivo compartido.",
                    ),
                    Ok(OpenState::Ended) if self.canceled => home::tr(
                        "The open request was canceled.",
                        "Se canceló la solicitud de apertura.",
                    ),
                    Ok(OpenState::Ended) if self.locked => home::tr(
                        "The protected folder is closed.",
                        "La carpeta protegida está cerrada.",
                    ),
                    Ok(OpenState::Ended) if matches!(self.subject, OpenSubject::Hosting(..)) => {
                        sharing::hosting_status(OpenState::Ended)
                    }
                    Ok(OpenState::Ended) => home::tr(
                        "The request ended. Reopen to request access again.",
                        "Terminó la solicitud. Vuelve a abrir para solicitar acceso.",
                    ),
                    Ok(OpenState::ApprovalCanceled) => home::tr(
                        "Folder approval was canceled.",
                        "Se canceló la autorización de la carpeta.",
                    ),
                    Ok(OpenState::ApplicationChangeRequested) => home::tr(
                        "Choose another approved app to request fresh access.",
                        "Elige otro programa autorizado para volver a solicitar acceso.",
                    ),
                    Ok(OpenState::FolderImportRequested) => home::tr(
                        "Choose the files to import in Mexasafe.",
                        "Elige los archivos que quieras importar en Mexasafe.",
                    ),
                    Ok(OpenState::FolderAppReviewRequested) => home::tr(
                        "Continue the app review request in the Mexasafe desktop.",
                        "Continúa la solicitud de revisión del programa en Mexasafe.",
                    ),
                    Ok(OpenState::FolderManagementRequested) => home::tr(
                        "Continue in Manage vault in the Mexasafe desktop.",
                        "Continúa en Administrar bóveda en Mexasafe.",
                    ),
                    Ok(OpenState::ApprovalExpired) => home::tr(
                        "Folder approval timed out.",
                        "Venció el plazo para autorizar la carpeta.",
                    ),
                    Ok(OpenState::VersionChanged) => home::tr(
                        "The file version changed. Reopen the file to work from the version in the vault.",
                        "La versión cambió. Vuelve a abrir el archivo para usar la versión de la bóveda.",
                    ),
                    Ok(OpenState::DeliveringDocument) if shared => home::tr(
                        "Receiving the file from the verified main PC…",
                        "Recibiendo el archivo del equipo principal verificado…",
                    ),
                    Ok(OpenState::DeliveringDocument) => home::tr(
                        "Preparing the approved file for delivery…",
                        "Preparando el envío del archivo autorizado…",
                    ),
                    Ok(OpenState::DeliveryTimedOut) => home::tr(
                        "Delivery of the approved file timed out.",
                        "Venció el plazo de entrega del archivo autorizado.",
                    ),
                    Ok(OpenState::DeliveryOverProfileLimit) if shared => home::tr(
                        "This file exceeds a shared access size limit.",
                        "El archivo supera el límite de tamaño para acceso compartido.",
                    ),
                    Ok(OpenState::DeliveryOverProfileLimit) => home::tr(
                        "This file exceeds the approved app's file size limit.",
                        "El archivo supera el límite de tamaño del programa autorizado.",
                    ),
                    Ok(OpenState::IntegrityFailed) if shared => home::tr(
                        "The main PC could not verify this file version.",
                        "El equipo principal no pudo verificar esta versión del archivo.",
                    ),
                    Ok(OpenState::IntegrityFailed) => home::tr(
                        "File integrity check failed. The protected session ended.",
                        "Falló la comprobación de integridad del archivo. Terminó la sesión protegida.",
                    ),
                    Ok(OpenState::SharedHostUnavailable) => home::tr(
                        "The main PC could no longer confirm shared access.",
                        "El equipo principal ya no pudo confirmar el acceso compartido.",
                    ),
                    Err(reason) => reason,
                };
                (message, state.map_or(true, OpenState::is_terminal))
            }
            OpenUpdate::Cancellation(result) => {
                self.control_pending = None;
                let message = match result {
                    Ok(OpenCancellation::Canceled) => {
                        self.can_cancel = false;
                        self.canceled = true;
                        if matches!(self.subject, OpenSubject::SharedFile(..)) {
                            home::tr(
                                "Shared access ended. The service is cleaning up.",
                                "El acceso compartido terminó. El servicio está cerrando la sesión.",
                            )
                        } else {
                            home::tr(
                                "Open canceled. The service is cleaning up.",
                                "Apertura cancelada. El servicio está cerrando la sesión.",
                            )
                        }
                    }
                    Ok(OpenCancellation::NoLongerPending) => {
                        self.can_cancel = false;
                        home::tr(
                            "The open request is no longer pending.",
                            "La solicitud de apertura ya no está pendiente.",
                        )
                    }
                    Err(reason) => reason,
                };
                (message, false)
            }
            OpenUpdate::Lock(result) => {
                self.control_pending = None;
                self.can_lock = false;
                self.can_handoff = false;
                match result {
                    Ok(()) => {
                        self.locked = true;
                        (
                            home::tr(
                                "Access ended. Closing the protected app…",
                                "El acceso terminó. Cerrando el programa protegido…",
                            ),
                            false,
                        )
                    }
                    Err(reason) => (reason, false),
                }
            }
        }
    }
}

fn open_status_prefix(slot: OpenMonitorSlot) -> &'static str {
    match slot {
        OpenMonitorSlot::Primary => "",
        OpenMonitorSlot::Handoff => home::tr("Other program · ", "Otro programa · "),
    }
}

fn open_description(subject: OpenSubject) -> String {
    match subject {
        OpenSubject::File { resource, .. } => {
            localized_format!("Resource {}", "Recurso {}", identifier_text(resource))
        }
        OpenSubject::SharedFile(_, resource) => {
            localized_format!(
                "Shared file {}",
                "Archivo compartido {}",
                identifier_text(resource)
            )
        }
        OpenSubject::Hosting(_, resource) => localized_format!(
            "Hosting file {}",
            "Alojando archivo {}",
            identifier_text(resource)
        ),
        OpenSubject::Database(resource, access) => {
            let scope = match access {
                Access::Read => home::tr("read only", "solo lectura"),
                Access::Write => home::tr("write only", "solo escritura"),
                Access::ReadWrite => home::tr("read and write", "lectura y escritura"),
                access => access.label(),
            };
            localized_format!(
                "Database {} · {scope}",
                "Base de datos {} · {scope}",
                identifier_text(resource)
            )
        }
        OpenSubject::Folder(_, count) => localized_format!(
            "Folder metadata for {count} files",
            "Metadatos de la carpeta para {count} archivos"
        ),
        OpenSubject::VaultFiles(_, _, true) => home::tr(
            "File Explorer folder unlock",
            "Desbloqueo de carpeta en el Explorador",
        )
        .to_owned(),
        OpenSubject::VaultFiles(_, count, false) => localized_format!(
            "Vault unlock for {count} files",
            "Desbloqueo de bóveda para {count} archivos"
        ),
        OpenSubject::ProtectedFolder(..) => {
            home::tr("Protected folder", "Carpeta protegida").into()
        }
        OpenSubject::MigratedFolder(folder) if folder.presentation.uses_explorer() => home::tr(
            "Open protected folder in Explorer",
            "Abrir carpeta protegida en el Explorador",
        )
        .into(),
        OpenSubject::MigratedFolder(_) => home::tr(
            "Migrated folder metadata",
            "Metadatos de la carpeta migrada",
        )
        .into(),
    }
}

fn show_open_status(window: HWND, slot: OpenMonitorSlot, description: &str, text: &str) {
    set_label(
        window,
        slot.controls().0,
        &format!("{}{text}\n{description}", open_status_prefix(slot)),
    );
}

fn show_shared_disconnect(window: HWND, vault: VaultId) {
    const RECONNECT: i32 = 1712;
    let choice = dialogs::task_dialog(
        window,
        localized_wide!("Mexasafe · Shared vault", "Mexasafe · Bóveda compartida"),
        localized_wide!("Shared access ended", "Terminó el acceso compartido"),
        home::tr(
            "The main PC could no longer confirm shared access. Reconnect to verify the host and your key again.",
            "El equipo principal ya no pudo confirmar el acceso compartido. Vuelve a conectarte para verificar el equipo y tu llave.",
        ),
        &[dialogs::task_button(
            RECONNECT,
            localized_wide!("Reconnect and verify", "Volver a conectar y verificar"),
        )],
        true,
    );
    if matches!(choice, Ok(RECONNECT)) && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault) {
        browse_shared_files(window, resources::Request { vault, after: None }, None);
    }
}

fn show_integrity_options(window: HWND, vault: VaultId, resource: ResourceId) {
    if dialogs::show_integrity_failure(window, dialogs::IntegrityFailure::File)
        && read_id(window, VAULT_FIELD).map(VaultId) == Some(vault)
        && REQUEST.with(|request| request.borrow().is_none())
    {
        // SAFETY: the metadata checkbox belongs to this window.
        unsafe {
            SendMessageW(
                GetDlgItem(window, i32::from(METADATA_MODE)),
                BM_SETCHECK,
                BST_CHECKED as usize,
                0,
            )
        };
        change_mode(window);
        set_resource(window, Some(resource));
        browse_profiles(window, false);
    }
}

fn show_resources(window: HWND, vault: VaultId, metadata: bool, page: resources::Page) {
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) || metadata_mode(window) != metadata
    {
        return;
    }
    reset_browse(window);
    // SAFETY: the list box copies each terminated string during the call.
    unsafe {
        let list = GetDlgItem(
            window,
            i32::from(if metadata {
                METADATA_LIST
            } else {
                RESOURCE_LIST
            }),
        );
        for entry in &page.entries {
            let resource = identifier_text(entry.resource);
            let label = if metadata {
                format!("{resource}   Metadata")
            } else if entry.edit_granted {
                format!("{resource}   View and edit")
            } else {
                format!("{resource}   View")
            };
            let text: Vec<_> = label.encode_utf16().chain([0]).collect();
            if SendMessageW(list, LB_ADDSTRING, 0, text.as_ptr() as LPARAM) < 0 {
                SendMessageW(list, LB_RESETCONTENT, 0, 0);
                status(window, "Could not display this vault's files.");
                return;
            }
        }
    }
    status(
        window,
        if page.entries.is_empty() {
            "No single files. Open protected folders in File Explorer."
        } else if metadata {
            "Select one file for details or select multiple files from the same folder."
        } else {
            "Select a file to see which programs can open it."
        },
    );
    BROWSE.with(|browse| browse.replace(Some((vault, metadata, page))));
}

fn reset_browse(window: HWND) {
    let had_page = BROWSE.with(|browse| browse.take().is_some());
    // SAFETY: these messages apply to the existing list and field controls.
    unsafe {
        for list in [RESOURCE_LIST, METADATA_LIST] {
            SendMessageW(GetDlgItem(window, i32::from(list)), LB_RESETCONTENT, 0, 0);
        }
        ShowWindow(GetDlgItem(window, i32::from(NEXT_BUTTON)), SW_HIDE);
        if had_page {
            SetDlgItemTextW(window, i32::from(RESOURCE_FIELD), w!(""));
        }
    }
}

fn select_resource(window: HWND) {
    // SAFETY: the message reads the index of the selection in this list box.
    let Ok(index) = usize::try_from(unsafe {
        SendMessageW(
            GetDlgItem(window, i32::from(RESOURCE_LIST)),
            LB_GETCURSEL,
            0,
            0,
        )
    }) else {
        return;
    };
    let Some(resource) = BROWSE.with(|browse| {
        let state = browse.borrow();
        let (vault, metadata, page) = state.as_ref()?;
        if read_id(window, VAULT_FIELD).map(VaultId) != Some(*vault)
            || *metadata != metadata_mode(window)
        {
            return None;
        }
        page.entries.get(index).map(|entry| entry.resource)
    }) else {
        return;
    };
    set_resource(window, Some(resource));
    browse_profiles(window, false);
}

fn selected_metadata_resources(window: HWND) -> Vec<[u8; 16]> {
    BROWSE.with(|browse| {
        let state = browse.borrow();
        let Some((vault, true, page)) = state.as_ref() else {
            return Vec::new();
        };
        if !metadata_mode(window) || read_id(window, VAULT_FIELD).map(VaultId) != Some(*vault) {
            return Vec::new();
        }
        let mut indices = [0i32; resources::PAGE_LIMIT];
        // SAFETY: the list box writes at most the supplied number of indices.
        let count = unsafe {
            SendMessageW(
                GetDlgItem(window, i32::from(METADATA_LIST)),
                LB_GETSELITEMS,
                indices.len(),
                indices.as_mut_ptr() as LPARAM,
            )
        };
        let Ok(count) = usize::try_from(count) else {
            return Vec::new();
        };
        indices
            .get(..count)
            .unwrap_or_default()
            .iter()
            .filter_map(|&index| {
                page.entries
                    .get(index as usize)
                    .map(|entry| entry.resource.0)
            })
            .collect()
    })
}

fn select_metadata(window: HWND) {
    let resources = selected_metadata_resources(window);
    if let [resource] = resources.as_slice() {
        set_resource(window, Some(ResourceId(*resource)));
        status(
            window,
            "Check approved apps for this file or select more files from the same folder.",
        );
    } else {
        set_resource(window, None);
        refresh_profile_controls(window);
        status(
            window,
            if resources.len() > 1 {
                "Unlock selected names to review the files from this folder."
            } else {
                "Select one file for details or multiple files from the same folder."
            },
        );
    }
}

fn set_resource(window: HWND, resource: Option<ResourceId>) {
    let text: Vec<_> = resource
        .map(identifier_text)
        .unwrap_or_default()
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: the resource edit control copies the terminated string.
    unsafe {
        SetDlgItemTextW(window, i32::from(RESOURCE_FIELD), text.as_ptr());
    }
}

fn identifier_text(resource: ResourceId) -> String {
    format!("{:032x}", u128::from_be_bytes(resource.0))
}

fn enable_workspace_handoff(window: HWND, controls_enabled: bool) {
    let available = controls_enabled && active_handoff_source().is_some();
    // SAFETY: the submenu belongs to the live desktop window.
    unsafe {
        let menu = GetMenu(window);
        if !menu.is_null() {
            let files = GetSubMenu(menu, VAULT_MENU_POSITION as i32);
            if !files.is_null() {
                EnableMenuItem(
                    files,
                    u32::from(WORKSPACE_HANDOFF_MENU),
                    if available { MF_ENABLED } else { MF_GRAYED },
                );
            }
        }
    }
}

fn set_controls(window: HWND, enabled: bool) {
    if SERVICE_PAGE.with_borrow(Option::is_some) {
        // SAFETY: Both action IDs identify children of the active status page.
        unsafe {
            for id in [SERVICE_RETRY, SERVICE_COPY, SERVICE_RECOVERY] {
                EnableWindow(GetDlgItem(window, i32::from(id)), i32::from(enabled));
            }
        }
        return;
    }
    update_dashboard_controls(window);
    enable_workspace_handoff(window, enabled);
    update_session_details_button(window);
    // SAFETY: these control IDs belong to the live window.
    unsafe {
        let menu = GetMenu(window);
        if !menu.is_null() {
            let flags = if enabled { MF_ENABLED } else { MF_GRAYED };
            EnableMenuItem(menu, VAULT_MENU_POSITION, MF_BYPOSITION | flags);
            let vault = GetSubMenu(menu, VAULT_MENU_POSITION as i32);
            for id in [BROWSE_BUTTON, VAULT_ACTIVITY_BUTTON] {
                EnableMenuItem(
                    vault,
                    u32::from(id),
                    if read_id(window, VAULT_FIELD).is_some() {
                        MF_ENABLED
                    } else {
                        MF_GRAYED
                    },
                );
            }
            DrawMenuBar(window);
        }
        for id in [
            CHOOSE_VAULT,
            OPEN_EXPLORER,
            IMPORT_FILES,
            MANAGE_VAULT,
            VAULT_FIELD,
            RESOURCE_FIELD,
            RESOURCE_LIST,
            METADATA_LIST,
            BROWSE_BUTTON,
            METADATA_MODE,
            VERSION_FIELD,
            DESTINATION_FIELD,
            VAULT_ACTIVITY_BUTTON,
            LOCKED_UNLOCK,
            LOCKED_RECOVERY,
            LOCKED_FOLDER_SETUP,
        ] {
            EnableWindow(GetDlgItem(window, i32::from(id)), i32::from(enabled));
        }
        let more = BROWSE.with(|browse| {
            browse
                .borrow()
                .as_ref()
                .is_some_and(|(_, _, page)| page.more)
        });
        let next = GetDlgItem(window, i32::from(NEXT_BUTTON));
        ShowWindow(
            next,
            if more && !dashboard_visible() {
                SW_SHOWNA
            } else {
                SW_HIDE
            },
        );
        EnableWindow(next, i32::from(enabled && more));
        EnableWindow(
            GetDlgItem(window, i32::from(UNLOCK_NAMES)),
            i32::from(
                enabled && !KEY_API_UNAVAILABLE.get() && read_id(window, VAULT_FIELD).is_some(),
            ),
        );
        let receipt = EXPORT_RECEIPT.with(|latest| *latest.borrow());
        let can_export = enabled
            && !metadata_mode(window)
            && receipt.is_none_or(|(_, value)| value.state != export::State::Pending);
        let can_check = enabled && receipt.is_some();
        EnableWindow(
            GetDlgItem(window, i32::from(EXPORT_BUTTON)),
            i32::from(can_export),
        );
        EnableWindow(
            GetDlgItem(window, i32::from(EXPORT_DESTINATION_BUTTON)),
            i32::from(can_export),
        );
        EnableWindow(
            GetDlgItem(window, i32::from(EXPORT_STATUS_BUTTON)),
            i32::from(can_check),
        );
    }
    refresh_profile_controls(window);
}

fn status(window: HWND, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{EVENT_OBJECT_NAMECHANGE, OBJID_CLIENT};
    set_label(window, STATUS_LABEL, message);
    set_label(window, DASHBOARD_STATUS, message);
    // Screen readers announce a changed name only when told about it.
    // SAFETY: the label belongs to this live window.
    unsafe {
        windows_sys::Win32::UI::Accessibility::NotifyWinEvent(
            EVENT_OBJECT_NAMECHANGE,
            GetDlgItem(window, i32::from(DASHBOARD_STATUS)),
            OBJID_CLIENT,
            0,
        );
    }
}

/// Sets a read-only list and shows its vertical scroll bar only on overflow.
fn set_list(window: HWND, list: u16, text: &str) {
    use windows_sys::Win32::{
        Foundation::RECT,
        UI::Controls::{EM_GETLINECOUNT, EM_GETRECT, EM_LINEINDEX, EM_POSFROMCHAR, ShowScrollBar},
    };
    set_label(window, list, text);
    // SAFETY: The edit control belongs to the live window; the messages
    // read its layout and retain no pointers.
    unsafe {
        let control = GetDlgItem(window, i32::from(list));
        let lines = SendMessageW(control, EM_GETLINECOUNT, 0, 0);
        let mut area = std::mem::zeroed::<RECT>();
        SendMessageW(control, EM_GETRECT, 0, &raw mut area as LPARAM);
        let second = SendMessageW(control, EM_LINEINDEX, 1, 0);
        let height = if second > 0 {
            let first = SendMessageW(control, EM_POSFROMCHAR, 0, 0);
            let next = SendMessageW(control, EM_POSFROMCHAR, second as WPARAM, 0);
            isize::from(((next >> 16) as i16 - (first >> 16) as i16).max(1))
        } else {
            1
        };
        let fits = (area.bottom - area.top) as isize / height;
        ShowScrollBar(control, SB_VERT, i32::from(second > 0 && lines > fits));
    }
}

fn set_label(window: HWND, label: u16, message: &str) {
    let message = home::translate(label, message);
    let wide: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: SetDlgItemTextW copies the terminated text before returning.
    unsafe { SetDlgItemTextW(window, i32::from(label), wide.as_ptr()) };
}

#[cfg(test)]
mod management_tests {
    use super::*;

    #[test]
    fn browse_originals_requires_the_submitted_source_or_a_matching_inventory() {
        const ORIGINAL: &str = r"C:\Original";
        const OTHER: &str = r"C:\Other";
        let mut source = MigrationSource::default();
        assert_eq!(source.original_location(), None);

        source.submitted_path = Some(ORIGINAL.to_owned());
        assert_eq!(source.original_location(), Some(ORIGINAL));

        source.scan = Some((
            OTHER.to_owned(),
            Ok(import::FolderInventory {
                entries: 1,
                bytes: 24,
                matches_approved: false,
            }),
        ));
        assert_eq!(source.original_location(), None);

        source.submitted_path = None;
        source.scan = Some((
            ORIGINAL.to_owned(),
            Ok(import::FolderInventory {
                entries: 1,
                bytes: 24,
                matches_approved: true,
            }),
        ));
        assert_eq!(source.original_location(), Some(ORIGINAL));
    }

    #[test]
    fn ready_folders_narrow_to_the_assigned_policy() {
        use vault_protocol::broker::catalog::Entry;
        let ready = [[1; 16], [2; 16]].map(|id| Entry {
            id,
            label: "Mexasafe folder".into(),
        });
        assert_eq!(
            super::ready_assigned_folders(&ready, &[[2; 16]]),
            vec![[2; 16]]
        );
        assert_eq!(
            super::ready_assigned_folders(&ready, &[]),
            vec![[1; 16], [2; 16]]
        );
        assert!(super::ready_assigned_folders(&ready, &[[3; 16]]).is_empty());
    }

    fn protected_folder_monitor() -> OpenMonitor {
        let (_send, updates) = std::sync::mpsc::channel();
        let (control, _receive) = std::sync::mpsc::sync_channel(1);
        OpenMonitor {
            receipt: OpenReceipt {
                request: RequestId([1; 16]),
                session: vault_protocol::SessionId([2; 16]),
            },
            subject: OpenSubject::ProtectedFolder(VaultId([3; 16])),
            description: String::new(),
            last_save: None,
            can_handoff: false,
            updates,
            control,
            can_cancel: false,
            can_lock: true,
            control_pending: None,
            canceled: false,
            locked: false,
            released: false,
            releasing: false,
            was_active: true,
            active_observed_at: None,
            save_block_reported: false,
            explorer_opened: false,
        }
    }

    fn observe(state: OpenState) -> OpenUpdate {
        OpenUpdate::State(Ok(OpenObservation {
            state,
            last_save: None,
            handoff_resource: None,
            reduced_desktop_protection: false,
            unencrypted_companion_profile: false,
        }))
    }

    #[test]
    fn save_warnings_preserve_the_session_outcome_in_both_languages() {
        for (spanish, uncertain, discarded) in [
            (false, "unconfirmed", "discarded"),
            (true, "sin confirmar", "descartaron"),
        ] {
            home::in_language(spanish, || {
                for (state, expected, other) in [
                    (OpenState::SaveUnconfirmed, uncertain, discarded),
                    (OpenState::UnsavedChangesDiscarded, discarded, uncertain),
                ] {
                    let (message, done) = protected_folder_monitor().apply(observe(state));
                    assert!(message.contains(expected));
                    assert!(!message.contains(other));
                    assert_eq!(done, state.is_terminal());
                }
            });
        }
    }

    #[test]
    fn returned_folder_teardown_keeps_the_return_message() {
        let mut monitor = protected_folder_monitor();
        assert_ne!(
            monitor.apply(observe(OpenState::WorkspaceUnavailable)).0,
            FOLDER_RETURNED
        );
        // VM 2026-12-10: the service tears the workspace down before the
        // desktop sees the return finish.
        monitor.releasing = true;
        for state in [
            OpenState::WorkspaceUnavailable,
            OpenState::Revoking,
            OpenState::Ended,
        ] {
            assert_eq!(monitor.apply(observe(state)).0, FOLDER_RETURNING);
        }
        monitor.releasing = false;
        monitor.released = true;
        for state in [
            OpenState::WorkspaceUnavailable,
            OpenState::Revoking,
            OpenState::Ended,
        ] {
            assert_eq!(monitor.apply(observe(state)).0, FOLDER_RETURNED);
        }
    }

    #[test]
    fn explorer_migrated_folder_retry_preserves_the_target_and_presentation() {
        let shortcut = MigratedFolderShortcut {
            vault: VaultId([1; 16]),
            profile: Some(ProfileId([2; 16])),
            collection: [3; 16],
            anchor: Some(ResourceId([4; 16])),
            presentation: FolderPresentation::OpenInExplorer,
        };
        let retry = shortcut.launch();
        assert_eq!(retry.vault, shortcut.vault);
        assert_eq!(retry.profile, shortcut.profile);
        assert_eq!(retry.presentation, FolderPresentation::OpenInExplorer);
        assert!(retry.presentation.uses_explorer());
        assert_eq!(
            retry.scope,
            FolderLaunchScope::Migrated {
                collection: shortcut.collection,
                anchor: shortcut.anchor,
            }
        );
    }

    #[test]
    #[ignore = "interactive Windows protected-folder app review fixture"]
    fn protected_folder_app_review_fixture() {
        let page = profiles::Page {
            entries: Vec::new(),
            more: false,
        };
        assert_eq!(
            dialogs::show_app_requirements(
                null_mut(),
                Some(&page),
                dialogs::AppRequirementsContext::ProtectedFolder
            ),
            dialogs::AppRequirementsAction::Draft
        );
    }

    #[test]
    #[ignore = "interactive Windows approved-app table fixture"]
    fn approved_app_table_fixture() {
        appearance::initialize();
        let page = profiles::Page {
            entries: (1..=profiles::PAGE_LIMIT)
                .map(|index| profiles::Entry {
                    profile: ProfileId([index as u8; 16]),
                    label: if index == 1 {
                        "Pilot document viewer".to_owned()
                    } else {
                        format!("Approved editor {index}")
                    },
                    edit_granted: index != 1,
                    checkpoint_resume: false,
                })
                .collect(),
            more: true,
        };
        assert_eq!(
            dialogs::show_app_requirements(
                null_mut(),
                Some(&page),
                dialogs::AppRequirementsContext::Launcher
            ),
            dialogs::AppRequirementsAction::NextPage
        );
        let page = profiles::Page {
            entries: page.entries,
            more: false,
        };
        assert_eq!(
            dialogs::show_app_requirements(
                null_mut(),
                Some(&page),
                dialogs::AppRequirementsContext::Launcher
            ),
            dialogs::AppRequirementsAction::Draft
        );
    }

    #[test]
    #[ignore = "interactive Windows app review draft fixture"]
    fn app_review_draft_fixture() {
        let image = std::env::current_exe().unwrap();
        let draft = vault_cli::app_review::draft(
            VaultId([2; 16]),
            vault_cli::app_review::Scope::File(ResourceId([3; 16])),
            Mode::View,
            image.to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(dialogs::review_app_draft(null_mut(), &draft), Ok(false));
    }

    #[test]
    #[ignore = "interactive Windows folder app request and status fixture"]
    fn folder_app_request_and_status_fixture() {
        let candidate = broker_app_review::Candidate {
            collection: [3; 16],
            digest: [4; 32],
            kind: broker_app_review::Kind::Installer,
            mode: Mode::View,
            name: "Disposable.MSI".to_owned(),
        };
        appearance::initialize();
        let submitted =
            dialogs::confirm_folder_app_review(null_mut(), &candidate, Some("Disposable folder"));
        let status = dialogs::show_folder_app_reviews(
            null_mut(),
            VaultId([2; 16]),
            &[broker_app_review::Entry {
                ticket: RequestId([5; 16]),
                state: broker_app_review::State::Pending,
                candidate,
            }],
            &BTreeMap::new(),
            None,
            None,
        );
        appearance::release();
        assert_eq!(submitted, Ok(true));
        assert!(matches!(status, Ok(dialogs::AppReviewListAction::Refresh)));
    }

    #[test]
    #[ignore = "interactive Windows share revocation fixture"]
    fn share_revocation_fixture() {
        appearance::initialize();
        dialogs::show_share_access_revoked(null_mut(), false);
        dialogs::show_share_access_revoked(null_mut(), true);
    }

    #[test]
    fn more_options_lock_now_follows_the_vault_state() {
        use vault_protocol::broker::protected_session::State;
        // Only a confirmed lock with nothing open here turns it off.
        assert!(!more_lock_enabled(Some(State::Locked), false, false));
        assert!(more_lock_enabled(Some(State::Locked), true, false));
        assert!(more_lock_enabled(None, false, false));
        assert!(more_lock_enabled(Some(State::Unlocking), false, false));
        assert!(!more_lock_enabled(None, true, true));
    }

    #[test]
    fn menu_keys_follow_language_and_require_a_fresh_alt_press() {
        let alt = 1 << 29;
        for (spanish, keys) in [(true, b"AY"), (false, b"MH")] {
            for &key in keys {
                let vk = usize::from(key);
                assert_eq!(menu_key(vk, alt, spanish), Some(key.to_ascii_lowercase()));
                assert_eq!(menu_key(vk, alt, !spanish), None);
                assert_eq!(menu_key(vk, 0, spanish), None);
                assert_eq!(menu_key(vk, alt | (1 << 30), spanish), None);
            }
        }
    }

    #[test]
    fn expanded_options_fit_the_monitor_work_area() {
        assert_eq!(fit_origin(106, 0, 766, OPTIONS_HEIGHT), 43);
        assert_eq!(fit_origin(106, 0, 766, VAULT_HEIGHT), 106);
        assert_eq!(fit_origin(-810, -1920, 0, WINDOW_WIDTH), -810);
        assert_eq!(fit_origin(-15, -1920, 0, WINDOW_WIDTH), -WINDOW_WIDTH);
        assert_eq!(fit_origin(20, 30, 710, OPTIONS_HEIGHT), 30);
    }

    #[test]
    fn switching_language_keeps_menu_actions_and_separators() {
        let menu = || {
            release_menu()
                .into_iter()
                .chain(more_menu())
                .chain(single_file_menu())
                .chain(sharing_database_menu())
                .chain(vault_management_actions(true, true, true, false))
                .map(|(id, caption)| {
                    let label = if id == 0 {
                        assert!(caption.is_null());
                        String::new()
                    } else {
                        // SAFETY: Each command caption is a terminated static string.
                        unsafe { windows::core::PCWSTR(caption).to_string() }.unwrap()
                    };
                    (id, label)
                })
                .collect::<Vec<_>>()
        };
        home::in_language(false, || {
            let english = menu();
            home::in_language(true, || {
                let spanish = menu();
                assert_eq!(english.len(), spanish.len());
                for ((id, en), (other, es)) in english.iter().zip(spanish) {
                    assert_eq!(*id, other);
                    if other != 0 {
                        assert!(!es.is_empty());
                        assert_ne!(en, &es);
                    }
                }
            });
            assert_eq!(english, menu());
        });
    }

    #[test]
    fn first_release_gui_hides_parked_actions_until_advanced() {
        let ids = |advanced, locked| {
            vault_management_actions(true, true, advanced, locked)
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(false, false),
            [
                OPEN_EXPLORER,
                DASHBOARD_EDIT_FOLDERS,
                DASHBOARD_EDIT_PROGRAMS,
                SET_UP_MEXASAFE_FOLDER,
                SECURITY_KEYS_MENU,
                VAULT_BACKUP_MENU,
                ADVANCED_VAULT_OPTIONS
            ]
        );
        assert_eq!(
            ids(false, true),
            [
                OPEN_EXPLORER,
                DASHBOARD_EDIT_FOLDERS,
                DASHBOARD_EDIT_PROGRAMS,
                SET_UP_MEXASAFE_FOLDER,
                SECURITY_KEYS_MENU
            ]
        );
        let advanced = ids(true, false);
        for parked in [
            OPEN_IMPORTED_FOLDERS,
            MIGRATION_MENU,
            ADD_APPROVED_APP,
            APP_REQUIREMENTS_BUTTON,
            SHARING_MENU,
            DATABASE_MENU,
            MANAGED_AUDIT,
            DOMAIN_REVIEW,
        ] {
            assert!(advanced.contains(&parked));
        }
        // Every former menu command stays reachable, once, on the top level or under More.
        let mut menu = release_menu()
            .iter()
            .chain(more_menu().iter())
            .chain(single_file_menu().iter())
            .chain(sharing_database_menu().iter())
            .map(|&(id, _)| id)
            .filter(|&id| id != 0)
            .collect::<Vec<_>>();
        let separators = single_file_menu()
            .iter()
            .filter(|&&(id, _)| id == 0)
            .count();
        menu.sort_unstable();
        menu.dedup();
        assert_eq!(
            menu.len(),
            release_menu().len() + more_menu().len() + single_file_menu().len() - separators
                + sharing_database_menu().len()
        );
        for parked in [
            SHARING_MENU,
            DATABASE_MENU,
            HOST_FILE_MENU,
            OPEN_SHARED_MENU,
            BROWSE_SHARED_MENU,
        ] {
            assert!(!release_menu().iter().any(|&(id, _)| id == parked));
        }
    }

    #[test]
    #[ignore = "interactive Windows vault management fixture"]
    fn vault_management_fixture() {
        assert_eq!(
            choose_vault_management(null_mut(), true, true, true, false),
            Ok(Some(APP_REQUIREMENTS_BUTTON))
        );
        assert_eq!(
            choose_vault_management(null_mut(), true, false, true, false),
            Ok(Some(VAULT_BACKUP_MENU))
        );
        assert_eq!(
            choose_vault_management(null_mut(), false, false, false, false),
            Ok(Some(CHOOSE_VAULT))
        );
    }

    #[test]
    #[ignore = "interactive Windows launcher handoff fixture"]
    fn folder_launcher_handoff_fixture() {
        let destination = PendingFolderHandoff {
            vault: VaultId([3; 16]),
            resource: ResourceId([4; 16]),
            kind: FolderHandoff::Import,
        };
        // SAFETY: The fixture uses ordinary controls and destroys its test window after the modal call.
        unsafe {
            let instance = GetModuleHandleW(null());
            let window = CreateWindowExW(
                0,
                w!("STATIC"),
                w!("Mexasafe launcher handoff fixture"),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                620,
                420,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            assert!(!window.is_null());
            for id in [VAULT_FIELD, RESOURCE_FIELD] {
                let field = CreateWindowExW(
                    0,
                    w!("EDIT"),
                    w!(""),
                    WS_CHILD,
                    0,
                    0,
                    20,
                    20,
                    window,
                    usize::from(id) as HMENU,
                    instance,
                    null(),
                );
                assert!(!field.is_null());
            }
            set_label(
                window,
                VAULT_FIELD,
                &format!("{:032x}", u128::from_be_bytes([5; 16])),
            );
            queue_folder_handoff(window, destination);
            poll_folder_handoff(window);
            assert!(PENDING_FOLDER_HANDOFF.get().is_none());
            queue_folder_handoff(
                window,
                PendingFolderHandoff {
                    kind: FolderHandoff::AppReview,
                    ..destination
                },
            );
            poll_folder_handoff(window);
            assert!(PENDING_FOLDER_HANDOFF.get().is_none());
            assert!(!REQUEST.with_borrow(Option::is_some));

            set_label(
                window,
                VAULT_FIELD,
                &format!("{:032x}", u128::from_be_bytes(destination.vault.0)),
            );
            ShowWindow(window, SW_SHOW);
            EnableWindow(window, 0);
            queue_folder_handoff(window, destination);
            poll_folder_handoff(window);
            assert!(
                PENDING_FOLDER_HANDOFF
                    .get()
                    .is_some_and(|queued| queued.resource == destination.resource)
            );
            EnableWindow(window, 1);
            poll_folder_handoff(window);
            assert!(PENDING_FOLDER_HANDOFF.get().is_none());
            assert!(!REQUEST.with_borrow(Option::is_some));
            set_resource(window, Some(ResourceId([9; 16])));
            let metadata = CreateWindowExW(
                0,
                w!("BUTTON"),
                w!("Metadata"),
                WS_CHILD | BS_AUTOCHECKBOX as u32,
                0,
                0,
                20,
                20,
                window,
                usize::from(METADATA_MODE) as HMENU,
                instance,
                null(),
            );
            assert!(!metadata.is_null());
            SendMessageW(metadata, BM_SETCHECK, BST_CHECKED as usize, 0);
            assert!(metadata_mode(window));
            queue_folder_handoff(
                window,
                PendingFolderHandoff {
                    kind: FolderHandoff::ManageVault,
                    ..destination
                },
            );
            poll_folder_handoff(window);
            assert!(PENDING_FOLDER_HANDOFF.get().is_none());
            assert!(!metadata_mode(window));
            assert_eq!(
                resource_scope(window),
                Some((destination.vault, destination.resource))
            );
            DestroyWindow(window);
        }
    }
}
