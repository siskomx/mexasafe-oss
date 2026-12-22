//! Present approved metadata inside the restricted desktop instance.

use std::{
    cell::RefCell,
    fmt::Write,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::ExitCode,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    Command, PROTOCOL_VERSION, ProfileId, Request, RequestId, ResourceId, SessionId, Success,
    VersionId,
    broker::{
        Mode, OpenReceipt, OpenState, Refusal, export, profiles, restore::State as RestoreState,
    },
    document,
    document::{export_request, history_preview, history_restore},
    folder,
    windows::Client,
};
use windows_sys::{
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            BeginPaint, COLOR_3DSHADOW, COLOR_BTNFACE, COLOR_BTNTEXT, COLOR_HIGHLIGHT,
            COLOR_HIGHLIGHTTEXT, COLOR_WINDOW, DC_BRUSH, DT_CALCRECT, DT_END_ELLIPSIS, DT_NOPREFIX,
            DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DrawTextW, EndPaint, FillRect, FrameRect,
            GetStockObject, GetSysColor, GetSysColorBrush, GetTextColor, HDC, IntersectClipRect,
            InvalidateRect, MapWindowPoints, PAINTSTRUCT, RestoreDC, SaveDC, SelectObject,
            SetBkMode, SetDCBrushColor, SetTextColor, TRANSPARENT, UpdateWindow,
        },
        Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer},
        System::{
            LibraryLoader::GetModuleHandleW,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::{
            Controls::{BCN_DROPDOWN, BS_SPLITBUTTON, NM_CUSTOMDRAW, NMCUSTOMDRAW, NMHDR},
            Input::KeyboardAndMouse::{
                EnableWindow, IsWindowEnabled, SetFocus, VK_DOWN, VK_NEXT, VK_PRIOR, VK_RETURN,
                VK_UP,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w,
};
use zeroize::Zeroizing;

use super::{
    appearance,
    dialogs::{IntegrityFailure, show_integrity_failure},
};

const CHECK_TIMER: usize = 1;
const CHECK_INTERVAL_MS: u32 = 350;
const SHOW_INTEGRITY_FAILURE: u32 = WM_APP + 1;
const CHANGE_FOLDER_APP: u32 = WM_APP + 2;
const SHOW_SHARE_ACCESS_REVOKED: u32 = WM_APP + 3;
const RETAINED_INTEGRITY_FAILURE: WPARAM = 1;
const FOLDER_FILE_INTEGRITY_FAILURE: WPARAM = 2;
const FOLDER_INTEGRITY_FAILURE: WPARAM = 3;
const OPEN_SPLIT: i32 = 120;
const MENU_OPEN_IN: usize = 1;
const MENU_CHOOSE_APP: usize = 2;
const OPEN_FILE: i32 = 121;
const EDIT_FILE: i32 = 122;
const APP_STATUS: i32 = 123;
const REFRESH_FOLDER: i32 = 124;
const CLOSE_FOLDER: i32 = 125;
const OPEN_PARENT: i32 = 126;
const OPEN_HISTORY: i32 = 127;
const NEXT_HISTORY: i32 = 128;
const REQUEST_DELETE: i32 = 130;
const APP_REQUIREMENTS: i32 = 131;
const REVIEW_STORAGE: i32 = 132;
const PREVIEW_VERSION: i32 = 133;
const APP_POLICY: i32 = 134;
const EXPORT_COPY: i32 = 135;
const CANCEL_FOLDER_OPEN: i32 = 136;
const LOCK_FOLDER_FILE: i32 = 137;
const REVIEW_RETENTION: i32 = 138;
const FOLDER_SAVE_OPTIONS: i32 = 139;
const FOLDER_SESSION_DETAILS: i32 = 140;
const FOLDER_KEY_STATUS: i32 = 141;
const FOLDER_IMPORT: i32 = 142;
const FOLDER_MANAGE: i32 = 143;
const PREVIEW_CURRENT: i32 = 199;
const HISTORY_PREVIEW_FIRST: i32 = 200;
const HISTORY_RESTORE_FIRST: i32 = HISTORY_PREVIEW_FIRST + document::HISTORY_PAGE_VERSIONS as i32;
const HISTORY_ACTION_END: i32 = HISTORY_RESTORE_FIRST + document::HISTORY_PAGE_VERSIONS as i32;
const HISTORY_ROW_HEIGHT: i32 = 58;
const HISTORY_ROWS_TOP: i32 = 140;
const FOLDER_NAV_TOP: i32 = 50;
const FOLDER_NAV_HEIGHT: i32 = 28;
const FOLDER_HEADINGS_TOP: i32 = 92;
const FOLDER_ROWS_TOP: i32 = FOLDER_HEADINGS_TOP + 22;
const FOLDER_ACTION_INSET: i32 = 8;
const FOLDER_NAMED_OPEN_WIDTH: i32 = 232;
const FOLDER_SELECTION_HEIGHT: i32 = 24;
const FOOTER_HEIGHT: i32 = 112 + FOLDER_SELECTION_HEIGHT;
const FILE_FOOTER_HEIGHT: i32 = 158;
const HISTORY_FOOTER_HEIGHT: i32 = 91;

pub(super) fn restricted_execution() -> Result<bool, ()> {
    let mut raw = null_mut();
    // SAFETY: The current process is valid and raw is a writable handle slot.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(());
    }
    // SAFETY: OpenProcessToken transferred a valid owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut restricted = 0u32;
    let mut size = 0;
    // SAFETY: TokenIsAppContainer returns a DWORD into the live output slot.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&raw mut restricted).cast(),
            size_of::<u32>() as u32,
            &mut size,
        )
    };
    match (ok != 0 && size as usize == size_of::<u32>(), restricted) {
        (true, 0) => Ok(false),
        (true, 1) => Ok(true),
        _ => Err(()),
    }
}

struct LocationWindow {
    client: Client,
    session: SessionId,
    details: Option<FileDetails>,
    folder_mode: bool,
    removed_mode: bool,
    scroll: i32,
    selected: Option<usize>,
    scroll_to_selection: bool,
    visible_rows: Vec<(usize, i32, i32)>,
    apps: Vec<profiles::Entry>,
    selected_profile: Option<ProfileId>,
    apps_confirmed: bool,
    app_discovery: Option<AppDiscovery>,
    folder_open: Option<FolderOpen>,
    change_app: Option<(folder::Row, Mode)>,
    folder_files: Vec<FolderFileMonitor>,
    history: Option<HistoryView>,
    preview: Option<HistoryPreviewStatus>,
    file_action_pending: Option<(RequestId, Instant, FileAction)>,
    retention_pending: Option<(RequestId, Instant, HistoryAction)>,
    export_pending: Option<(RequestId, Instant, Instant)>,
}

#[derive(Clone, Copy)]
enum HistoryAction {
    ChangeRetention,
    Purge,
    RestoreCollection,
}

struct HistoryPreviewStatus {
    receipt: OpenReceipt,
    state: OpenState,
    next_poll: Instant,
}

struct FolderOpen {
    id: RequestId,
    resource: Option<ResourceId>,
    deadline: Instant,
    phase: FolderOpenPhase,
    submission_confirmed: bool,
    cancel_requested: bool,
    file_scope: Option<(folder::Row, Mode)>,
}

struct FolderFileMonitor {
    navigation: RequestId,
    resource: ResourceId,
    last_status: folder::selection::Status,
    observed_at: Option<Instant>,
    next_poll: Instant,
}

enum FolderOpenPhase {
    CheckingNavigation {
        snapshot: [u8; 16],
        child: Option<Zeroizing<String>>,
    },
    FolderApproval,
    FolderPresentation,
    FileApproval,
    FileDelivery,
}

struct AppDiscovery {
    row: folder::Row,
    deadline: Instant,
    after: Option<vault_protocol::ProfileId>,
    open_when_ready: bool,
}

#[derive(Clone, Copy)]
enum FolderOpenChoice<'a> {
    Checking,
    Subfolder,
    Unavailable,
    Single { label: &'a str, can_edit: bool },
    Multiple,
}

impl FolderOpenChoice<'_> {
    fn show_app_availability(self) -> bool {
        matches!(self, Self::Single { .. } | Self::Unavailable)
    }

    fn has_open_menu(self) -> bool {
        matches!(self, Self::Single { can_edit: true, .. } | Self::Multiple)
    }
}

#[derive(Clone, Copy)]
enum FileAction {
    Restore,
    Delete,
}

struct HistoryView {
    base: Option<VersionId>,
    base_label: Zeroizing<Vec<u16>>,
    base_date: Zeroizing<Vec<u16>>,
    next: Option<[u8; 16]>,
    rows: Vec<FileRow>,
    can_restore: bool,
}

struct FileDetails {
    folder: Zeroizing<Vec<u16>>,
    rows: Vec<FileRow>,
    version: Option<Zeroizing<Vec<u16>>>,
    current_version: Option<VersionId>,
    navigation_snapshot: Option<[u8; 16]>,
    can_request_parent: bool,
    can_request_child: bool,
    delete_version: Option<VersionId>,
}

impl FileDetails {
    fn empty() -> Self {
        Self {
            folder: Zeroizing::new(Vec::new()),
            rows: Vec::new(),
            version: None,
            current_version: None,
            navigation_snapshot: None,
            can_request_parent: false,
            can_request_child: false,
            delete_version: None,
        }
    }
}

struct FileRow {
    name: Zeroizing<Vec<u16>>,
    size: Zeroizing<Vec<u16>>,
    selection: Option<folder::Row>,
    child: Option<Zeroizing<String>>,
    retained: Option<VersionId>,
    version_date: Zeroizing<Vec<u16>>,
}

fn protected_text(text: &str) -> Zeroizing<Vec<u16>> {
    let mut wide = Zeroizing::new(Vec::with_capacity(text.len()));
    wide.extend(text.encode_utf16());
    wide
}

impl LocationWindow {
    fn connect() -> Result<Self, ()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut client, session) =
            Client::connect_from_launch_workspace(deadline).map_err(|_| ())?;
        while !session_active(&mut client, session, deadline)? {
            if Instant::now() >= deadline {
                return Err(());
            }
            thread::sleep(Duration::from_millis(25));
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        let (details, folder_mode, history) = match load_folder(&mut client, session, deadline)? {
            Some(folder) => (folder, true, None),
            None => match load_file(&mut client, session, deadline)? {
                Some(file) => (file, false, None),
                None => {
                    let removed = load_history(&mut client, session, true, None, None, deadline)?;
                    (FileDetails::empty(), false, Some(removed))
                }
            },
        };
        if !session_active(&mut client, session, deadline)? {
            return Err(());
        }
        Ok(Self {
            client,
            session,
            folder_mode,
            removed_mode: history.is_some(),
            details: Some(details),
            scroll: 0,
            selected: None,
            scroll_to_selection: false,
            visible_rows: Vec::new(),
            apps: Vec::new(),
            selected_profile: None,
            apps_confirmed: false,
            app_discovery: None,
            folder_open: None,
            change_app: None,
            folder_files: Vec::new(),
            history,
            file_action_pending: None,
            retention_pending: None,
            export_pending: None,
            preview: None,
        })
    }

    fn lock_folder_view(&mut self, window: HWND) {
        // Hide protected names before waiting for the broker to revoke the view.
        // SAFETY: This window belongs to the current restricted UI thread.
        unsafe { ShowWindow(window, SW_HIDE) };
        self.details.take();
        if let Ok(id) = request_id() {
            let _ = self.client.call(
                &Request {
                    version: PROTOCOL_VERSION,
                    id,
                    command: Command::Lock {
                        session: self.session,
                    },
                },
                Instant::now() + Duration::from_secs(1),
            );
        }
    }

    fn storage_usage(&mut self) -> Result<document::StorageUsage, &'static str> {
        if self.file_action_pending.is_some() {
            return Err("Wait for the current file request to finish.");
        }
        let request = document::Request {
            id: request_id().map_err(|_| "Could not prepare the storage request.")?,
            session: self.session,
            command: document::Command::StorageUsage,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        self.client
            .call_document(&request, deadline, |reply| match reply.outcome {
                Ok(document::Success::StorageUsage(usage)) => Ok(usage),
                Err(document::Failure::AccessDenied) => {
                    Err("Storage review requires an administrator grant for this folder.")
                }
                _ => Err("The service could not confirm storage usage."),
            })
            .map_err(|_| "The service could not confirm storage usage.")?
    }

    fn history_maintenance(&mut self) -> Result<document::HistoryMaintenance, &'static str> {
        let request = document::Request {
            id: request_id().map_err(|_| "Could not prepare the history request.")?,
            session: self.session,
            command: document::Command::HistoryMaintenance,
        };
        self.client
            .call_document(
                &request,
                Instant::now() + Duration::from_secs(2),
                |reply| match reply.outcome {
                    Ok(document::Success::HistoryMaintenance(history)) => Ok(history),
                    Err(document::Failure::AccessDenied) => {
                        Err("Review requires a retention or purge grant for this folder.")
                    }
                    _ => Err("The service could not confirm the retained history."),
                },
            )
            .map_err(|_| "The service could not confirm the retained history.")?
    }

    fn start_history_maintenance(&mut self, window: HWND, action: document::retention::Action) {
        use document::retention::{Action, Request, State};

        if self.retention_pending.is_some()
            || self.file_action_pending.is_some()
            || self.export_pending.is_some()
        {
            return;
        }
        let kind = match action {
            Action::Start { .. } => HistoryAction::ChangeRetention,
            Action::StartPurge { .. } => HistoryAction::Purge,
            Action::StartRestore { .. } => HistoryAction::RestoreCollection,
            Action::Status(_) => return,
        };
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the history maintenance request.");
            return;
        };
        let response = self.client.request_retention_change(
            Request {
                id,
                session: self.session,
                action,
            },
            Instant::now() + Duration::from_secs(2),
        );
        match response {
            Ok(Ok(State::Pending | State::Unconfirmed)) => {
                self.retention_pending = Some((id, Instant::now() + Duration::from_secs(65), kind));
                self.update_history_buttons(window);
                folder_status(window, history_maintenance_status(kind, State::Pending));
            }
            Ok(Ok(state)) => self.finish_history_maintenance(window, kind, state),
            Ok(Err(Refusal::Denied)) => {
                folder_status(window, "The service denied this history action.")
            }
            Ok(Err(Refusal::Unavailable)) => {
                folder_status(window, "The service could not queue this history action.")
            }
            Err(_) => self.finish_history_maintenance(window, kind, State::Unconfirmed),
        }
    }

    fn check_retention_change(&mut self, window: HWND) {
        use document::retention::{Action, Request, State};

        let Some((ticket, deadline, kind)) = self.retention_pending else {
            return;
        };
        let now = Instant::now();
        let state = if now >= deadline {
            State::Unconfirmed
        } else {
            let Ok(id) = request_id() else {
                return;
            };
            let response = self.client.request_retention_change(
                Request {
                    id,
                    session: self.session,
                    action: Action::Status(ticket),
                },
                now + Duration::from_millis(900),
            );
            match response {
                Ok(Ok(State::Pending)) | Ok(Err(Refusal::Unavailable)) => return,
                Ok(Ok(state)) => state,
                _ => State::Unconfirmed,
            }
        };
        self.retention_pending = None;
        self.finish_history_maintenance(window, kind, state);
    }

    fn finish_history_maintenance(
        &mut self,
        window: HWND,
        kind: HistoryAction,
        state: document::retention::State,
    ) {
        use document::retention::State;
        let message = history_maintenance_status(kind, state);
        if matches!(kind, HistoryAction::RestoreCollection)
            && matches!(
                state,
                State::Committed | State::Unconfirmed | State::StaleReview
            )
        {
            self.history = None;
            self.removed_mode = false;
            self.details = load_file(
                &mut self.client,
                self.session,
                Instant::now() + Duration::from_secs(2),
            )
            .ok()
            .flatten();
            self.update_history(window, message);
            return;
        }
        if matches!(kind, HistoryAction::Purge)
            && matches!(
                state,
                State::Committed | State::Unconfirmed | State::StaleReview
            )
            && self.history.take().is_some()
        {
            self.update_history(window, message);
        } else {
            self.update_history_buttons(window);
            folder_status(window, message);
        }
    }

    fn export_selection(&self) -> Option<(SessionId, VersionId)> {
        if self.history.is_some()
            || self.preview.is_some()
            || self.file_action_pending.is_some()
            || self.export_pending.is_some()
            || self.retention_pending.is_some()
        {
            return None;
        }
        Some((self.session, self.details.as_ref()?.current_version?))
    }

    fn check_export(&mut self, window: HWND) {
        let Some((ticket, next_poll, expires)) = self.export_pending else {
            return;
        };
        let now = Instant::now();
        if now < next_poll {
            return;
        }
        let outcome = if now >= expires {
            export::State::Unconfirmed
        } else {
            let Ok(id) = request_id() else { return };
            let request = export_request::Request {
                id,
                session: self.session,
                action: export_request::Action::Status(ticket),
            };
            match self
                .client
                .request_file_export(request, now + Duration::from_secs(2))
            {
                Ok(Ok(receipt)) => receipt.state,
                Ok(Err(Refusal::Unavailable)) => export::State::Pending,
                _ => export::State::Unconfirmed,
            }
        };
        if outcome == export::State::Pending {
            self.export_pending = Some((ticket, now + Duration::from_secs(1), expires));
            return;
        }
        self.export_pending = None;
        let message = match outcome {
            export::State::Exported => "Export confirmed. The copy is outside vault protection.",
            export::State::Declined => "Export approval ended. No copy was released.",
            export::State::Failed => "The service could not complete the export.",
            _ => "Export outcome unconfirmed. Check the original receipt before retrying.",
        };
        show_export_ticket(window, ticket, message);
        self.update_history_buttons(window);
    }

    fn open_history(&mut self, window: HWND, older: bool) {
        if self.file_action_pending.is_some() {
            return;
        }
        let (expected, after) = if older {
            let Some(history) = &self.history else { return };
            let Some(after) = history.next else { return };
            (history.base, Some(after))
        } else if self.history.is_some() && !self.removed_mode {
            self.history = None;
            self.update_history(window, "");
            return;
        } else {
            (None, None)
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        self.history = load_history(
            &mut self.client,
            self.session,
            self.removed_mode,
            after,
            expected,
            deadline,
        )
        .ok()
        .filter(|_| session_active(&mut self.client, self.session, deadline) == Ok(true));
        self.update_history(window, self.history_status(after.is_none()));
        if self.history.is_some() {
            // SAFETY: The live history window handles arrow keys for its rows.
            unsafe {
                SetFocus(window);
            }
        }
    }

    fn history_status(&self, first: bool) -> &'static str {
        match self.history.as_ref() {
            None if self.removed_mode => {
                "Deleted-file history is unavailable. Reopen the file to check its current state."
            }
            None => "Version history is unavailable. Try opening file details again.",
            Some(page) if page.base.is_none() => {
                "Use Older versions to continue looking for retained versions."
            }
            Some(page) if page.rows.is_empty() && page.next.is_some() => {
                "No file changes on this page. Use Older versions to continue."
            }
            Some(page) if page.rows.is_empty() && first => "No earlier versions are available.",
            Some(page) if page.rows.is_empty() => "No more versions are available.",
            Some(_) => "",
        }
    }

    fn update_history(&mut self, window: HWND, message: &str) {
        self.scroll = 0;
        self.selected = None;
        self.visible_rows.clear();
        folder_status(window, message);
        // SAFETY: These controls belong to the current live metadata window.
        unsafe {
            SetDlgItemTextW(
                window,
                OPEN_HISTORY,
                if self.removed_mode {
                    w!("Refresh history")
                } else if self.history.is_some() {
                    w!("Back to file details")
                } else {
                    w!("Version history")
                },
            );
            let more = GetDlgItem(window, NEXT_HISTORY);
            ShowWindow(
                more,
                if self.history.is_some() {
                    SW_SHOWNA
                } else {
                    SW_HIDE
                },
            );
            let show = if self.history.is_some() {
                SW_HIDE
            } else {
                SW_SHOWNA
            };
            for id in [REVIEW_STORAGE, REVIEW_RETENTION, APP_POLICY, EXPORT_COPY] {
                ShowWindow(GetDlgItem(window, id), show);
            }
            InvalidateRect(window, null(), 1);
        }
        position_file_controls(window, self.history.is_some());
        position_history_actions(window, &[], (false, false, false));
        self.update_history_buttons(window);
    }

    fn update_history_buttons(&self, window: HWND) {
        let idle = self.file_action_pending.is_none()
            && self.export_pending.is_none()
            && self.retention_pending.is_none();
        let can_delete = self.history.is_none()
            && self
                .details
                .as_ref()
                .is_some_and(|details| details.delete_version.is_some());
        let more = self
            .history
            .as_ref()
            .is_some_and(|page| page.next.is_some());
        // SAFETY: These controls belong to the live file-details window.
        unsafe {
            EnableWindow(GetDlgItem(window, OPEN_HISTORY), i32::from(idle));
            EnableWindow(GetDlgItem(window, REVIEW_STORAGE), i32::from(idle));
            EnableWindow(GetDlgItem(window, REVIEW_RETENTION), i32::from(idle));
            EnableWindow(
                GetDlgItem(window, APP_POLICY),
                i32::from(idle && !self.removed_mode),
            );
            EnableWindow(GetDlgItem(window, NEXT_HISTORY), i32::from(idle && more));
            EnableWindow(
                GetDlgItem(window, EXPORT_COPY),
                i32::from(self.export_selection().is_some()),
            );
            let preview = GetDlgItem(window, PREVIEW_VERSION);
            let close = self
                .preview
                .as_ref()
                .is_some_and(|status| status.state != OpenState::Revoking);
            EnableWindow(preview, i32::from(idle && close));
            ShowWindow(
                preview,
                if self.preview.is_some() {
                    SW_SHOWNA
                } else {
                    SW_HIDE
                },
            );
            let delete = GetDlgItem(window, REQUEST_DELETE);
            EnableWindow(delete, i32::from(idle && can_delete));
            ShowWindow(delete, if can_delete { SW_SHOWNA } else { SW_HIDE });
            InvalidateRect(window, null(), 1);
        }
    }

    fn history_actions(&self) -> (bool, bool, bool) {
        let Some(page) = self.history.as_ref().filter(|page| page.base.is_some()) else {
            return (false, false, false);
        };
        let idle = self.file_action_pending.is_none()
            && self.export_pending.is_none()
            && self.retention_pending.is_none();
        (
            !self.removed_mode && self.preview.is_none(),
            page.can_restore,
            idle,
        )
    }

    fn preview_selection(&self, row: Option<usize>) -> Option<(SessionId, VersionId, VersionId)> {
        if self.removed_mode || self.file_action_pending.is_some() || self.preview.is_some() {
            return None;
        }
        let history = self.history.as_ref()?;
        let current = history.base?;
        let selected = match row {
            Some(index) => history.rows.get(index)?.retained?,
            None => current,
        };
        Some((self.session, current, selected))
    }

    fn check_history_preview(&mut self, window: HWND, close: bool) {
        let Some(preview) = &mut self.preview else {
            return;
        };
        let now = Instant::now();
        if !close && now < preview.next_poll {
            return;
        }
        let Ok(id) = request_id() else { return };
        preview.next_poll = now + Duration::from_millis(700);
        let outcome = self.client.history_preview_control(
            history_preview::Control {
                id,
                source: self.session,
                receipt: preview.receipt,
                close,
            },
            now + Duration::from_secs(1),
        );
        let state = match outcome {
            Ok(Ok(state)) => state,
            Ok(Err(Refusal::Unavailable)) if !close => return,
            _ => {
                folder_status(window, "The preview status could not be confirmed.");
                return;
            }
        };
        if state == preview.state && !close {
            return;
        }
        preview.state = state;
        let message = match state {
            OpenState::Pending | OpenState::CheckingDirectory => {
                "Waiting for hardware approval and the protected app."
            }
            OpenState::ConnectingApplication => {
                "Waiting for the approved app to open the protected preview."
            }
            OpenState::DeliveringDocument => "Preparing the protected version.",
            OpenState::DeliveryTimedOut => "Delivery of the protected version timed out.",
            OpenState::DeliveryOverProfileLimit => {
                "This version exceeds the approved app's file size limit."
            }
            OpenState::VersionChanged => {
                "The file changed. Reopen version history to choose a retained version."
            }
            OpenState::WorkspaceStorageFull => "There is not enough disk space to open this file.",
            OpenState::KeyMonitoringNeeded => super::enrollment::association_needed(),
            OpenState::CheckpointUnavailable => "The protected checkpoint is unavailable.",
            state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges) => {
                super::enrollment::key_removed_message(state)
            }
            OpenState::HandoffSourceUnavailable => "The source session is unavailable.",
            OpenState::WorkspaceUnavailable => {
                "Mexasafe could not prepare this file to open. Try again shortly."
            }
            OpenState::ApplicationLaunchFailed => {
                "The approved app could not start in a protected session."
            }
            OpenState::ApplicationModuleUnavailable => {
                "The service could not verify a required app component."
            }
            OpenState::ApplicationDidNotConnect => {
                "The approved app did not establish a protected connection."
            }
            OpenState::Active | OpenState::SavePaused => "Read-only preview is open.",
            OpenState::SaveBlockedByProtection => "Endpoint protection paused a save.",
            OpenState::SaveUnconfirmed => "The protected preview ended.",
            OpenState::UnsavedChangesDiscarded => "The protected preview ended.",
            OpenState::ShareAccessRevoked | OpenState::ShareAccessRevokedWithUnsavedChanges => {
                folder_file_status(state)
            }
            OpenState::SaveBusy => "The vault is busy.",
            OpenState::Reverifying => "Verify with your security key to keep the preview open.",
            OpenState::ReverificationEnded => {
                "Verification ended. The protected preview is closing."
            }
            OpenState::Revoking => "Closing the protected preview…",
            OpenState::Ended
            | OpenState::ApprovalCanceled
            | OpenState::ApprovalExpired
            | OpenState::ApplicationChangeRequested
            | OpenState::FolderImportRequested
            | OpenState::FolderAppReviewRequested
            | OpenState::FolderManagementRequested => "The protected preview ended.",
            OpenState::IntegrityFailed => {
                "This version failed its integrity check. The preview ended."
            }
            OpenState::SharedHostUnavailable => "The protected preview ended.",
        };
        if state.is_terminal() {
            self.preview = None;
        }
        folder_status(window, message);
        self.update_history_buttons(window);
        if state == OpenState::IntegrityFailed {
            post_integrity_failure(window, RETAINED_INTEGRITY_FAILURE);
        }
    }

    fn select_history_row(&mut self, window: HWND, index: usize) {
        self.selected = Some(index);
        self.scroll_to_selection = true;
        self.update_history_buttons(window);
        // SAFETY: Invalidate the live file-details window after changing selection.
        unsafe {
            InvalidateRect(window, null(), 1);
        }
    }

    fn request_restore(&mut self, window: HWND) {
        let Some(history) = self.history.as_ref().filter(|page| page.can_restore) else {
            return;
        };
        let Some(base) = history.base else { return };
        let Some(retained) = self
            .selected
            .and_then(|index| history.rows.get(index))
            .and_then(|row| row.retained)
        else {
            return;
        };
        let action = if self.removed_mode {
            history_restore::Action::StartDeleted {
                retained,
                removed: base,
            }
        } else {
            history_restore::Action::Start {
                retained,
                current: base,
            }
        };
        self.start_file_action(window, FileAction::Restore, action);
    }

    fn request_delete(&mut self, window: HWND) {
        if self.history.is_some() {
            return;
        }
        if let Some(current) = self
            .details
            .as_ref()
            .and_then(|details| details.delete_version)
        {
            self.start_file_action(
                window,
                FileAction::Delete,
                history_restore::Action::Delete { current },
            );
        }
    }

    fn start_file_action(
        &mut self,
        window: HWND,
        kind: FileAction,
        action: history_restore::Action,
    ) {
        if self.file_action_pending.is_some() {
            return;
        }
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the file request.");
            return;
        };
        let result = self.client.request_history_restore(
            history_restore::Request {
                id,
                session: self.session,
                action,
            },
            Instant::now() + Duration::from_secs(2),
        );
        if let Ok(Ok(RestoreState::Pending(ticket))) = result {
            self.file_action_pending =
                Some((ticket, Instant::now() + Duration::from_secs(65), kind));
            // SAFETY: Keep keyboard focus in the live window when disabling the clicked control.
            unsafe {
                SetFocus(window);
            }
        }
        self.show_file_action_result(window, kind, id, result);
    }

    fn check_file_action(&mut self, window: HWND) {
        let Some((ticket, expires, kind)) = self.file_action_pending else {
            return;
        };
        let now = Instant::now();
        if now >= expires {
            self.show_file_action_result(window, kind, ticket, Ok(Ok(RestoreState::Unconfirmed)));
            return;
        }
        let Ok(id) = request_id() else { return };
        let result = self.client.request_history_restore(
            history_restore::Request {
                id,
                session: self.session,
                action: history_restore::Action::Status(ticket),
            },
            now + Duration::from_secs(2),
        );
        if matches!(
            result,
            Ok(Err(Refusal::Unavailable) | Ok(RestoreState::Pending(_)))
        ) {
            return;
        }
        self.show_file_action_result(window, kind, ticket, result);
    }

    fn show_file_action_result(
        &mut self,
        window: HWND,
        kind: FileAction,
        ticket: RequestId,
        result: Result<Result<RestoreState, Refusal>, vault_protocol::windows::Error>,
    ) {
        match kind {
            FileAction::Restore => self.show_restore_result(window, ticket, result),
            FileAction::Delete => self.show_delete_result(window, ticket, result),
        }
    }

    fn show_delete_result(
        &mut self,
        window: HWND,
        ticket: RequestId,
        result: Result<Result<RestoreState, Refusal>, vault_protocol::windows::Error>,
    ) {
        let was_pending = self.file_action_pending.is_some();
        if !matches!(result, Ok(Ok(RestoreState::Pending(_)))) {
            self.file_action_pending = None;
        }
        let ticket = u128::from_be_bytes(ticket.0);
        let message = match result {
            Ok(Ok(RestoreState::Pending(_))) => format!(
                "Review the file and version in the hardware prompt.\nDeletion receipt {ticket:032x}"
            ),
            Ok(Ok(RestoreState::Committed(_))) => {
                self.details = None;
                "File deleted. Protected history is retained.".into()
            }
            Ok(Ok(RestoreState::Declined)) => "Deletion declined.".into(),
            Ok(Ok(RestoreState::Failed)) => "The service could not delete this version.".into(),
            Ok(Err(Refusal::Unavailable)) if !was_pending => {
                "The service is busy. Try again after current approvals finish.".into()
            }
            Ok(Err(Refusal::Denied)) if !was_pending => {
                if let Some(details) = &mut self.details {
                    details.delete_version = None;
                }
                "Deletion denied. Reopen file details to check the current version.".into()
            }
            _ => {
                self.details = None;
                format!(
                    "Deletion result unconfirmed. Use Check deletion status in Mexasafe.\nDeletion receipt {ticket:032x}"
                )
            }
        };
        self.update_history(window, &message);
    }

    fn show_restore_result(
        &mut self,
        window: HWND,
        ticket: RequestId,
        result: Result<Result<RestoreState, Refusal>, vault_protocol::windows::Error>,
    ) {
        let was_pending = self.file_action_pending.is_some();
        if result.is_err() {
            self.details = None;
        }
        let message = match result {
            Ok(Ok(RestoreState::Pending(_))) => {
                let message = format!(
                    "Review both versions in the hardware approval prompt.\nRestore receipt {:032x}",
                    u128::from_be_bytes(ticket.0),
                );
                folder_status(window, &message);
                self.update_history_buttons(window);
                return;
            }
            Ok(Ok(RestoreState::Committed(_))) => {
                self.file_action_pending = None;
                self.history = None;
                self.removed_mode = false;
                self.details = load_file(
                    &mut self.client,
                    self.session,
                    Instant::now() + Duration::from_secs(2),
                )
                .ok()
                .flatten();
                self.update_history(window, "Restore committed. The vault saved a new version.");
                return;
            }
            Ok(Ok(RestoreState::Declined)) => "Restore declined.",
            Ok(Ok(RestoreState::Failed)) => "The service could not restore this version.",
            Ok(Err(Refusal::Denied)) if !was_pending => {
                self.history = None;
                self.update_history(
                    window,
                    "Restore denied. Reopen version history to check current access.",
                );
                return;
            }
            Ok(Err(Refusal::Unavailable)) => {
                "The service is busy. Try again after current approvals finish."
            }
            _ => {
                self.file_action_pending = None;
                self.history = None;
                let message = format!(
                    "Restore result unconfirmed. Use Check restore status in Mexasafe.\nRestore receipt {:032x}",
                    u128::from_be_bytes(ticket.0),
                );
                self.update_history(window, &message);
                return;
            }
        };
        self.file_action_pending = None;
        folder_status(window, message);
        self.update_history_buttons(window);
    }

    fn selected_row(&self) -> Option<folder::Row> {
        self.details.as_ref()?.rows.get(self.selected?)?.selection
    }

    fn selected_file_name(&self) -> Option<&[u16]> {
        let row = self.details.as_ref()?.rows.get(self.selected?)?;
        row.selection?;
        Some(&row.name)
    }

    fn selected_child(&self) -> bool {
        self.details
            .as_ref()
            .and_then(|details| details.rows.get(self.selected?))
            .is_some_and(|row| row.child.is_some())
    }

    fn is_folder(&self) -> bool {
        self.folder_mode
    }

    fn select_row(&mut self, window: HWND, index: usize) {
        if self.selected == Some(index) {
            return;
        }
        appearance::update_revocation(window, None);
        self.folder_open
            .take_if(|request| matches!(request.phase, FolderOpenPhase::CheckingNavigation { .. }));
        self.selected = Some(index);
        self.scroll_to_selection = true;
        self.clear_app_picker();
        self.app_discovery = self.selected_row().map(|row| AppDiscovery {
            row,
            deadline: Instant::now() + Duration::from_secs(6),
            after: None,
            open_when_ready: false,
        });
        self.update_open_buttons(window);
        // SAFETY: The live window owns the row display.
        unsafe { InvalidateRect(window, null(), 1) };
        folder_status(
            window,
            if self.selected_child() {
                "Opening a subfolder requires fresh hardware approval."
            } else {
                "Checking approved apps…"
            },
        );
    }

    fn clear_app_picker(&mut self) {
        self.apps.clear();
        self.selected_profile = None;
        self.apps_confirmed = false;
    }

    fn refresh_folder(&mut self, window: HWND) {
        appearance::update_revocation(window, None);
        self.folder_open
            .take_if(|request| matches!(request.phase, FolderOpenPhase::CheckingNavigation { .. }));
        let previously_selected = self.selected_row().map(|row| row.resource);
        self.details.take();
        self.selected = None;
        self.scroll = 0;
        self.scroll_to_selection = false;
        self.visible_rows.clear();
        self.clear_app_picker();
        self.app_discovery = None;
        self.update_open_buttons(window);
        folder_status(window, "Refreshing protected folder…");
        // SAFETY: Invalidation applies to the live window and takes no borrowed data.
        unsafe {
            InvalidateRect(window, null(), 1);
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        let Ok(Some(details)) = load_folder(&mut self.client, self.session, deadline) else {
            folder_status(window, "Could not refresh the folder. Try again.");
            return;
        };
        if session_active(&mut self.client, self.session, deadline) != Ok(true) {
            folder_status(window, "Protected folder access ended.");
            return;
        }
        let selected = previously_selected.and_then(|resource| {
            details
                .rows
                .iter()
                .position(|row| row.selection.is_some_and(|row| row.resource == resource))
        });
        let has_rows = !details.rows.is_empty();
        self.details = Some(details);
        self.update_open_buttons(window);
        if let Some(index) = selected {
            self.select_row(window, index);
        } else {
            folder_status(
                window,
                if has_rows {
                    "Select a file or subfolder."
                } else {
                    ""
                },
            );
            // SAFETY: Invalidation applies to the live window and takes no borrowed data.
            unsafe {
                InvalidateRect(window, null(), 1);
            }
        }
    }

    fn poll_app_discovery(&mut self, window: HWND) -> bool {
        let Some(mut discovery) = self.app_discovery.take() else {
            return false;
        };
        if self.selected_row() != Some(discovery.row) {
            return false;
        }
        let deadline = discovery
            .deadline
            .min(Instant::now() + Duration::from_secs(1));
        let mut failure = "The service could not check apps. Refresh the folder and try again.";
        if Instant::now() < deadline {
            let response = request_id().ok().and_then(|id| {
                self.client
                    .folder_applications(
                        folder::applications::Request {
                            id,
                            row: discovery.row,
                            after: discovery.after,
                        },
                        deadline,
                    )
                    .ok()
            });
            match response {
                Some(Ok(page)) => {
                    let open = !page.more && discovery.open_when_ready;
                    if let Some(last) = page.entries.last() {
                        discovery.after = Some(last.profile);
                    }
                    self.apps.extend(page.entries);
                    self.apps_confirmed = !page.more;
                    if page.more {
                        discovery.deadline = Instant::now() + Duration::from_secs(6);
                        self.app_discovery = Some(discovery);
                    }
                    self.update_open_buttons(window);
                    let status =
                        if matches!(self.folder_open_choice(), FolderOpenChoice::Single { .. }) {
                            "One approved app is available for this file.".into()
                        } else if let Some(app) = self.selected_app() {
                            let scope = if app.edit_granted {
                                "view and edit"
                            } else {
                                "view"
                            };
                            format!("{} can {scope} this file.", app.label)
                        } else if page.more {
                            "Choose an approved app. Checking for more apps…".into()
                        } else if self.apps.is_empty() {
                            "No approved app supports this file.".into()
                        } else {
                            "Choose an approved app.".into()
                        };
                    folder_status(window, &status);
                    return open;
                }
                Some(Err(Refusal::Unavailable)) => {
                    self.app_discovery = Some(discovery);
                    return false;
                }
                Some(Err(Refusal::Denied)) => {
                    failure = "The service denied app access for this file.";
                }
                _ => {}
            }
        }
        self.clear_app_picker();
        self.update_open_buttons(window);
        folder_status(window, failure);
        false
    }

    fn selected_app(&self) -> Option<&profiles::Entry> {
        if !self.apps_confirmed {
            return None;
        }
        if let [app] = self.apps.as_slice() {
            return Some(app);
        }
        self.apps
            .iter()
            .find(|app| Some(app.profile) == self.selected_profile)
    }

    fn no_approved_app(&self) -> bool {
        self.apps_confirmed && self.apps.is_empty() && self.selected_row().is_some()
    }

    fn has_app_choices(&self) -> bool {
        self.apps_confirmed && self.apps.len() > 1 && self.selected_row().is_some()
    }

    fn folder_open_choice(&self) -> FolderOpenChoice<'_> {
        if self.selected_child() {
            FolderOpenChoice::Subfolder
        } else if self.has_app_choices() {
            FolderOpenChoice::Multiple
        } else if self.no_approved_app() {
            FolderOpenChoice::Unavailable
        } else if let Some(app) = self.selected_app() {
            FolderOpenChoice::Single {
                label: &app.label,
                can_edit: app.edit_granted,
            }
        } else {
            FolderOpenChoice::Checking
        }
    }

    fn hand_off_folder_row(
        &mut self,
        window: HWND,
        row: folder::Row,
        kind: folder::selection::Handoff,
    ) -> bool {
        if self.folder_open.is_some() || self.selected_row() != Some(row) {
            return false;
        }
        let Ok(id) = request_id() else {
            folder_status(window, "Could not pass the file to the program.");
            return false;
        };
        match self.client.request_folder_handoff(
            id,
            row,
            kind,
            Instant::now() + Duration::from_secs(1),
        ) {
            Ok(Ok(())) => {
                self.details.take();
                true
            }
            Ok(Err(folder::Failure::StaleSnapshot)) => {
                folder_status(window, "Refresh the folder before trying again.");
                false
            }
            _ => {
                folder_status(
                    window,
                    "The Mexasafe service did not confirm that the program received the file.",
                );
                false
            }
        }
    }

    fn update_open_buttons(&self, window: HWND) {
        let choice = self.folder_open_choice();
        let ready = self.folder_open.is_none();
        show_folder_open_choice(window, choice, ready);
        // SAFETY: These controls belong to the live folder window.
        unsafe {
            let app = self.selected_app();
            EnableWindow(
                GetDlgItem(window, FOLDER_IMPORT),
                i32::from(ready && self.selected_row().is_some()),
            );
            let manage = GetDlgItem(window, FOLDER_MANAGE);
            let can_manage = ready && self.folder_files.is_empty();
            ShowWindow(manage, if can_manage { SW_SHOWNA } else { SW_HIDE });
            EnableWindow(
                manage,
                i32::from(can_manage && self.selected_row().is_some()),
            );
            SetDlgItemTextW(window, EDIT_FILE, w!("Resume unsaved changes…"));
            let can_edit = app.is_some_and(|app| app.edit_granted && app.checkpoint_resume);
            let edit = GetDlgItem(window, EDIT_FILE);
            ShowWindow(edit, if can_edit { SW_SHOWNA } else { SW_HIDE });
            EnableWindow(edit, i32::from(ready && can_edit));
            EnableWindow(
                GetDlgItem(window, OPEN_PARENT),
                i32::from(ready && self.parent_snapshot().is_some()),
            );
            EnableWindow(
                GetDlgItem(window, APP_REQUIREMENTS),
                i32::from(self.selected_row().is_some()),
            );
            ShowWindow(
                GetDlgItem(window, APP_REQUIREMENTS),
                if ready { SW_SHOWNA } else { SW_HIDE },
            );
            ShowWindow(
                GetDlgItem(window, CANCEL_FOLDER_OPEN),
                if ready { SW_HIDE } else { SW_SHOWNA },
            );
            SetDlgItemTextW(
                window,
                LOCK_FOLDER_FILE,
                if self.folder_files.len() > 1 {
                    w!("Lock selected file")
                } else {
                    w!("Lock active file")
                },
            );
            ShowWindow(
                GetDlgItem(window, LOCK_FOLDER_FILE),
                if self.lockable_folder_file().is_some() {
                    SW_SHOWNA
                } else {
                    SW_HIDE
                },
            );
            let save_blocked = self.displayed_folder_file().is_some_and(|monitor| {
                monitor.last_status.state == OpenState::SaveBlockedByProtection
            });
            ShowWindow(
                GetDlgItem(window, FOLDER_SAVE_OPTIONS),
                if save_blocked { SW_SHOWNA } else { SW_HIDE },
            );
            ShowWindow(
                GetDlgItem(window, FOLDER_SESSION_DETAILS),
                if self.active_folder_session().is_some() {
                    SW_SHOWNA
                } else {
                    SW_HIDE
                },
            );
        }
        position_folder_actions(window, choice, self.selected, &self.visible_rows);
    }

    fn parent_snapshot(&self) -> Option<[u8; 16]> {
        self.details
            .as_ref()
            .filter(|details| details.can_request_parent)?
            .navigation_snapshot
    }

    fn open_parent(&mut self, window: HWND) {
        if let Some(snapshot) = self.parent_snapshot() {
            self.begin_navigation(window, snapshot, None);
        }
    }

    fn open_child(&mut self, window: HWND) {
        let Some((snapshot, name)) = self.details.as_ref().and_then(|details| {
            let name = details.rows.get(self.selected?)?.child.as_ref()?;
            Some((
                details.navigation_snapshot?,
                Zeroizing::new(name.as_str().to_owned()),
            ))
        }) else {
            return;
        };
        self.begin_navigation(window, snapshot, Some(name));
    }

    fn begin_navigation(
        &mut self,
        window: HWND,
        snapshot: [u8; 16],
        child: Option<Zeroizing<String>>,
    ) {
        if self.folder_open.is_some() {
            return;
        }
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the folder request.");
            return;
        };
        self.folder_open = Some(FolderOpen {
            id,
            resource: None,
            deadline: Instant::now() + Duration::from_secs(6),
            phase: FolderOpenPhase::CheckingNavigation { snapshot, child },
            submission_confirmed: false,
            cancel_requested: false,
            file_scope: None,
        });
        self.poll_folder_open(window, false);
    }

    fn cancel_folder_open(&mut self, window: HWND) {
        match self.folder_open.as_ref() {
            Some(request)
                if !matches!(request.phase, FolderOpenPhase::CheckingNavigation { .. }) =>
            {
                self.poll_folder_open(window, true)
            }
            Some(_) => {
                self.folder_open = None;
                self.update_open_buttons(window);
                folder_status(window, "Folder request canceled before approval.");
            }
            None => {}
        }
    }

    fn poll_folder_open(&mut self, window: HWND, cancel: bool) {
        use folder::selection::{Status, StatusKind};

        let Some(mut request) = self.folder_open.take() else {
            return;
        };
        request.cancel_requested |= cancel;
        let cancel = request.cancel_requested;
        let now = Instant::now();
        let mut last_save = None;
        let mut reduced_desktop_protection = false;
        let mut unencrypted_companion_profile = false;
        let message = if now >= request.deadline {
            if matches!(request.phase, FolderOpenPhase::CheckingNavigation { .. }) {
                "Mexasafe could not confirm managed folder access in time."
            } else {
                "The service did not confirm the open request outcome."
            }
        } else if let FolderOpenPhase::CheckingNavigation { snapshot, child } = &request.phase {
            let result = self.client.navigate_folder(
                request.id,
                self.session,
                *snapshot,
                child.as_ref().map(|name| name.as_str()),
                request.deadline.min(now + Duration::from_secs(2)),
            );
            match result {
                Ok(outcome @ (Ok(()) | Err(folder::Failure::Unconfirmed))) => {
                    request.phase = FolderOpenPhase::FolderApproval;
                    request.deadline = now + Duration::from_secs(65);
                    let confirmed = outcome.is_ok();
                    request.submission_confirmed = confirmed;
                    self.folder_open = Some(request);
                    if confirmed {
                        "Folder approval pending. Follow the hardware prompt."
                    } else {
                        "Checking whether the service received the folder request…"
                    }
                }
                Ok(Err(folder::Failure::CheckingDirectory)) => {
                    self.folder_open = Some(request);
                    "Checking managed folder access…"
                }
                Ok(Err(folder::Failure::AccessDenied)) => "The requested folder is unavailable.",
                Ok(Err(folder::Failure::StaleSnapshot)) => {
                    self.refresh_folder(window);
                    if self.details.is_some() {
                        folder_status(
                            window,
                            "The folder changed. Review it before opening another folder.",
                        );
                    }
                    return;
                }
                Ok(Err(folder::Failure::Unavailable)) => {
                    "Folder approval is temporarily unavailable. Try again shortly."
                }
                _ => "The folder request is unconfirmed. Check for a prompt before retrying.",
            }
        } else {
            let file = matches!(
                request.phase,
                FolderOpenPhase::FileApproval | FolderOpenPhase::FileDelivery
            );
            let Ok(id) = request_id() else {
                self.folder_open = Some(request);
                return;
            };
            let reply = self
                .client
                .folder_navigation_status(
                    folder::selection::StatusRequest {
                        id,
                        session: self.session,
                        navigation: request.id,
                        kind: if cancel {
                            StatusKind::Cancel
                        } else if file {
                            StatusKind::ObserveWithSave
                        } else {
                            StatusKind::Observe
                        },
                    },
                    request.deadline.min(now + Duration::from_secs(1)),
                )
                .map(|reply| {
                    reply.map(|status| {
                        last_save = status.last_save;
                        reduced_desktop_protection = status.reduced_desktop_protection;
                        unencrypted_companion_profile = status.unencrypted_companion_profile;
                        status.state
                    })
                });
            if matches!(reply, Ok(Ok(_))) {
                request.submission_confirmed = true;
            }
            match reply {
                Ok(Ok(OpenState::CheckingDirectory)) => {
                    self.folder_open = Some(request);
                    "Checking managed access…"
                }
                Ok(Ok(OpenState::Pending)) => {
                    self.folder_open = Some(request);
                    if cancel {
                        "Checking cancellation with the service…"
                    } else if file {
                        "Opening the protected file…"
                    } else {
                        "Opening the protected folder…"
                    }
                }
                Ok(Ok(OpenState::ConnectingApplication)) => {
                    if !file && !matches!(request.phase, FolderOpenPhase::FolderPresentation) {
                        request.phase = FolderOpenPhase::FolderPresentation;
                        request.deadline =
                            now + Duration::from_millis(
                                vault_protocol::broker::INITIAL_FOLDER_PRESENTATION_MS,
                            ) + Duration::from_secs(5);
                    }
                    self.folder_open = Some(request);
                    if file {
                        "Waiting for the approved app to connect…"
                    } else {
                        "Opening the protected folder…"
                    }
                }
                Ok(Ok(OpenState::DeliveringDocument)) => {
                    if !matches!(request.phase, FolderOpenPhase::FileDelivery) {
                        request.phase = FolderOpenPhase::FileDelivery;
                        request.deadline =
                            now + Duration::from_millis(
                                vault_protocol::broker::INITIAL_FOLDER_FILE_DELIVERY_MS,
                            ) + Duration::from_secs(5);
                    }
                    self.folder_open = Some(request);
                    if cancel {
                        "Checking whether the open was canceled…"
                    } else {
                        "Preparing the approved file…"
                    }
                }
                Ok(Ok(OpenState::Revoking)) => {
                    self.folder_open = Some(request);
                    "The service is closing the protected session…"
                }
                Ok(Err(Refusal::Unavailable)) => {
                    self.folder_open = Some(request);
                    if cancel {
                        "Cancel result unconfirmed. Checking open status…"
                    } else {
                        "Checking the approval outcome…"
                    }
                }
                Ok(Err(Refusal::Denied)) if !request.submission_confirmed => {
                    "The service has no confirmed open receipt for this request."
                }
                Ok(Ok(
                    state @ (OpenState::Active
                    | OpenState::SavePaused
                    | OpenState::SaveBlockedByProtection
                    | OpenState::SaveBusy
                    | OpenState::Reverifying),
                )) if file => {
                    if let Some(resource) = request.resource {
                        self.folder_files.push(FolderFileMonitor {
                            navigation: request.id,
                            resource,
                            last_status: Status {
                                state,
                                last_save,
                                handoff_resource: None,
                                reduced_desktop_protection,
                                unencrypted_companion_profile,
                            },
                            observed_at: Some(Instant::now()),
                            next_poll: now + Duration::from_secs(1),
                        });
                    }
                    if cancel {
                        "The protected app is already active. Use the file lock to end access."
                    } else {
                        folder_file_status(state)
                    }
                }
                Ok(Ok(OpenState::Active | OpenState::SavePaused)) if cancel => {
                    "The protected session is already active."
                }
                Ok(Ok(OpenState::Active | OpenState::SavePaused)) => {
                    // SAFETY: enqueue closure after this state borrow returns.
                    unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
                    "Protected folder session active."
                }
                Ok(Ok(
                    state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges),
                )) => folder_file_status(state),
                Ok(Ok(
                    state @ (OpenState::KeyMonitoringNeeded | OpenState::CheckpointUnavailable),
                )) => folder_file_status(state),
                Ok(Ok(OpenState::ApprovalCanceled)) => "The open request was canceled.",
                Ok(Ok(OpenState::ApplicationChangeRequested)) => {
                    self.change_app = request.file_scope;
                    // SAFETY: The chooser runs from a new message after this state borrow ends.
                    unsafe { PostMessageW(window, CHANGE_FOLDER_APP, 0, 0) };
                    "Choose another approved app to request fresh access."
                }
                Ok(Ok(OpenState::ApprovalExpired)) => "Approval timed out.",
                Ok(Ok(OpenState::VersionChanged)) => {
                    "The file version changed. Refresh the folder and select the file again."
                }
                Ok(Ok(OpenState::DeliveryTimedOut)) => "Delivery of the approved file timed out.",
                Ok(Ok(OpenState::DeliveryOverProfileLimit)) => {
                    "This file exceeds the approved app's file size limit."
                }
                Ok(Ok(OpenState::SaveUnconfirmed)) => {
                    folder_file_status(OpenState::SaveUnconfirmed)
                }
                Ok(Ok(OpenState::UnsavedChangesDiscarded)) => {
                    folder_file_status(OpenState::UnsavedChangesDiscarded)
                }
                Ok(Ok(
                    state @ (OpenState::ShareAccessRevoked
                    | OpenState::ShareAccessRevokedWithUnsavedChanges),
                )) => {
                    post_share_access_revoked(window, state);
                    folder_file_status(state)
                }
                Ok(Ok(OpenState::ReverificationEnded)) => {
                    folder_file_status(OpenState::ReverificationEnded)
                }
                Ok(Ok(OpenState::Ended)) => {
                    "The open request ended before activation was confirmed."
                }
                Ok(Ok(OpenState::IntegrityFailed)) if file => {
                    post_integrity_failure(window, FOLDER_FILE_INTEGRITY_FAILURE);
                    "The file failed its integrity check."
                }
                Ok(Ok(OpenState::IntegrityFailed)) => {
                    post_integrity_failure(window, FOLDER_INTEGRITY_FAILURE);
                    "The protected folder failed its integrity check."
                }
                Ok(Ok(OpenState::WorkspaceStorageFull)) => {
                    "There is not enough disk space to open this file."
                }
                Ok(Ok(OpenState::WorkspaceUnavailable)) => {
                    "Mexasafe could not prepare this file to open. Try again shortly."
                }
                Ok(Ok(OpenState::ApplicationLaunchFailed)) => {
                    "The approved app could not start in a protected session."
                }
                Ok(Ok(OpenState::ApplicationModuleUnavailable)) => {
                    "The service could not verify a required app component."
                }
                Ok(Ok(OpenState::ApplicationDidNotConnect)) => {
                    if file {
                        "The approved app did not establish a protected connection."
                    } else {
                        "The destination folder did not report that its view was ready."
                    }
                }
                _ if cancel => {
                    "The service could not confirm cancellation. Check for a pending prompt."
                }
                _ => "The service could not confirm the protected open status.",
            }
        };
        self.update_open_buttons(window);
        show_folder_file_status(
            window,
            message,
            last_save,
            reduced_desktop_protection,
            unencrypted_companion_profile,
        );
    }

    fn poll_folder_file(&mut self, window: HWND) {
        use folder::selection::{StatusKind, StatusRequest};

        let now = Instant::now();
        let Some(monitor) = self
            .folder_files
            .iter_mut()
            .filter(|monitor| monitor.next_poll <= now)
            .min_by_key(|monitor| monitor.next_poll)
        else {
            return;
        };
        monitor.next_poll = now + Duration::from_secs(1);
        let navigation = monitor.navigation;
        let Ok(id) = request_id() else { return };
        let result = self.client.folder_navigation_status(
            StatusRequest {
                id,
                session: self.session,
                navigation,
                kind: StatusKind::ObserveWithSave,
            },
            now + Duration::from_millis(750),
        );
        match result {
            Ok(Ok(status)) => self.show_folder_file_observation(window, navigation, status),
            Ok(Err(Refusal::Denied)) => {
                let was_displayed = self
                    .displayed_folder_file()
                    .is_some_and(|monitor| monitor.navigation == navigation);
                self.folder_files
                    .retain(|monitor| monitor.navigation != navigation);
                self.update_open_buttons(window);
                if was_displayed {
                    appearance::update_revocation(window, None);
                    folder_status(window, "The protected app status is no longer available.");
                }
            }
            _ => {
                if let Some(monitor) = self
                    .folder_files
                    .iter_mut()
                    .find(|file| file.navigation == navigation)
                    && monitor.observed_at.take().is_some()
                {
                    self.update_open_buttons(window);
                }
            }
        }
    }

    fn show_folder_file_observation(
        &mut self,
        window: HWND,
        navigation: RequestId,
        mut status: folder::selection::Status,
    ) {
        let was_displayed = self
            .displayed_folder_file()
            .is_some_and(|monitor| monitor.navigation == navigation);
        let Some(index) = self
            .folder_files
            .iter()
            .position(|monitor| monitor.navigation == navigation)
        else {
            return;
        };
        let monitor = &mut self.folder_files[index];
        let was_unconfirmed = monitor.observed_at.replace(Instant::now()).is_none();
        status.last_save = status.last_save.or(monitor.last_status.last_save);
        if status == monitor.last_status {
            if was_unconfirmed {
                self.update_open_buttons(window);
            }
            return;
        }
        monitor.last_status = status;
        if status.state.is_terminal() {
            self.folder_files.remove(index);
        }
        self.update_open_buttons(window);
        if status.state == OpenState::IntegrityFailed {
            post_integrity_failure(window, FOLDER_FILE_INTEGRITY_FAILURE);
        }
        post_share_access_revoked(window, status.state);
        if was_displayed {
            appearance::update_revocation(window, Some(status.state));
            show_folder_file_status(
                window,
                folder_file_status(status.state),
                status.last_save,
                status.reduced_desktop_protection,
                status.unencrypted_companion_profile,
            );
        }
    }

    fn displayed_folder_file(&self) -> Option<&FolderFileMonitor> {
        if let [monitor] = self.folder_files.as_slice() {
            return Some(monitor);
        }
        let selected = self.selected_row()?.resource;
        self.folder_files
            .iter()
            .rev()
            .find(|monitor| monitor.resource == selected)
    }

    fn lockable_folder_file(&self) -> Option<RequestId> {
        let monitor = self.displayed_folder_file()?;
        matches!(
            monitor.last_status.state,
            OpenState::Active
                | OpenState::SavePaused
                | OpenState::SaveBlockedByProtection
                | OpenState::SaveBusy
                | OpenState::Reverifying
        )
        .then_some(monitor.navigation)
    }

    fn active_folder_session(&self) -> Option<&FolderFileMonitor> {
        self.displayed_folder_file().filter(|monitor| {
            super::dialogs::active_session_state(monitor.last_status.state)
                && monitor
                    .observed_at
                    .is_some_and(|time| time.elapsed() <= Duration::from_secs(3))
        })
    }

    fn lock_folder_file(&mut self, window: HWND) {
        let Some(navigation) = self.lockable_folder_file() else {
            return;
        };
        self.lock_folder_navigation(window, navigation);
    }

    fn lock_folder_navigation(&mut self, window: HWND, navigation: RequestId) {
        use folder::selection::{StatusKind, StatusRequest};

        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the session lock.");
            return;
        };
        let result = self.client.folder_navigation_status(
            StatusRequest {
                id,
                session: self.session,
                navigation,
                kind: StatusKind::LockFile,
            },
            Instant::now() + Duration::from_secs(2),
        );
        match result {
            Ok(Ok(status)) => self.show_folder_file_observation(window, navigation, status),
            Ok(Err(Refusal::Denied)) => folder_status(window, "The service refused the file lock."),
            _ => folder_status(window, "The service could not confirm the file lock."),
        }
    }

    fn open_selected(&mut self, window: HWND, mode: Mode, resume_checkpoint: bool) {
        if self.folder_open.is_some() {
            return;
        }
        if self.selected_child() {
            if mode == Mode::View {
                self.open_child(window);
            }
            return;
        }
        let Some(row) = self.selected_row() else {
            return;
        };
        let Some(app) = self.selected_app() else {
            return;
        };
        appearance::update_revocation(window, None);
        if (mode == Mode::Edit && !app.edit_granted)
            || (resume_checkpoint && !app.checkpoint_resume)
        {
            return;
        }
        if self.folder_files.len() >= folder::selection::MAX_OPEN_RECEIPTS {
            folder_status(
                window,
                "Close or lock an active file before opening another.",
            );
            return;
        }
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the file request.");
            return;
        };
        let request = folder::selection::Request {
            id,
            session: row.session,
            snapshot: row.snapshot,
            resource: row.resource,
            version: row.version,
            profile: app.profile,
            mode,
            resume_checkpoint,
        };
        let result = self
            .client
            .select_folder_file(request, Instant::now() + Duration::from_secs(2));
        let status = match result {
            Ok(outcome @ (Ok(()) | Err(folder::Failure::Unconfirmed))) => {
                let confirmed = outcome.is_ok();
                self.folder_open = Some(FolderOpen {
                    id,
                    resource: Some(row.resource),
                    deadline: Instant::now() + Duration::from_secs(65),
                    phase: FolderOpenPhase::FileApproval,
                    submission_confirmed: confirmed,
                    cancel_requested: false,
                    file_scope: Some((row, mode)),
                });
                self.update_open_buttons(window);
                if confirmed {
                    "Opening with the approved app…"
                } else {
                    "Checking whether the service received the file request…"
                }
            }
            Ok(Err(folder::Failure::AccessDenied)) => {
                "The service denied the selected app or access mode."
            }
            Ok(Err(folder::Failure::StaleSnapshot)) => {
                self.refresh_folder(window);
                if self.selected_row().is_some() {
                    folder_status(
                        window,
                        "The file changed. Review the updated row before opening it again.",
                    );
                }
                return;
            }
            Ok(Err(folder::Failure::Unavailable)) => {
                "The service could not queue the approval request."
            }
            _ => "The approval request is unconfirmed. Check for a prompt before retrying.",
        };
        folder_status(window, status);
    }
}

fn open_folder_selection(window: HWND, cell: &RefCell<LocationWindow>) {
    let Ok(mut state) = cell.try_borrow_mut() else {
        return;
    };
    if state.folder_open.is_some() {
        return;
    }
    if let Some(discovery) = &mut state.app_discovery {
        discovery.open_when_ready = true;
    } else if state.selected_child() {
        state.open_selected(window, Mode::View, false);
    } else if let Some(app) = state.selected_app() {
        let mode = preferred_folder_mode(app);
        state.open_selected(window, mode, false);
    } else if let Some(row) = state.selected_row().filter(|_| state.has_app_choices()) {
        drop(state);
        choose_folder_app_for(window, cell, (row, None));
    }
}

fn preferred_folder_mode(app: &profiles::Entry) -> Mode {
    if app.edit_granted {
        Mode::Edit
    } else {
        Mode::View
    }
}

fn select_folder_open_action(window: HWND, cell: &RefCell<LocationWindow>, button: HWND) {
    let (row, app, multiple) = {
        let Ok(state) = cell.try_borrow() else { return };
        if !state.folder_open_choice().has_open_menu() || state.folder_open.is_some() {
            return;
        }
        let Some(row) = state.selected_row() else {
            return;
        };
        (row, state.selected_app().cloned(), state.has_app_choices())
    };
    let action = folder_open_menu(window, button, app.as_ref(), multiple);
    // SAFETY: The nested menu loop can close the vault. Verify the window
    // still owns this state before dispatching any selection.
    if (unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) })
        != std::ptr::from_ref(cell).addr() as isize
    {
        return;
    }
    let Ok(mut state) = cell.try_borrow_mut() else {
        return;
    };
    if state.selected_row() != Some(row)
        || state.folder_open.is_some()
        || !state.folder_open_choice().has_open_menu()
        || state.selected_app() != app.as_ref()
    {
        return;
    }
    match action {
        MENU_OPEN_IN if app.is_some() => state.open_selected(window, Mode::View, false),
        MENU_CHOOSE_APP if multiple => {
            drop(state);
            choose_folder_app_for(window, cell, (row, None));
        }
        _ => {}
    }
}

fn folder_open_menu(
    window: HWND,
    button: HWND,
    app: Option<&profiles::Entry>,
    multiple: bool,
) -> usize {
    // SAFETY: The button is a child of this window. The thread owns the menu
    // from construction until the popup loop returns.
    unsafe {
        let mut bounds = RECT::default();
        if GetWindowRect(button, &mut bounds) == 0 {
            return 0;
        }
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        let label = app.map(|app| {
            let name = app
                .label
                .replace('&', "&&")
                .replace(['\t', '\r', '\n'], " ");
            format!("View in {name}")
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>()
        });
        let ready = label
            .as_ref()
            .is_none_or(|label| AppendMenuW(menu, MF_STRING, MENU_OPEN_IN, label.as_ptr()) != 0)
            && (!multiple
                || AppendMenuW(
                    menu,
                    MF_STRING,
                    MENU_CHOOSE_APP,
                    w!("Choose protected app…"),
                ) != 0);
        let action = if ready {
            TrackPopupMenu(
                menu,
                TPM_RIGHTALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                bounds.right,
                bounds.bottom,
                0,
                window,
                null(),
            ) as usize
        } else {
            0
        };
        DestroyMenu(menu);
        action
    }
}

fn choose_folder_app_for(
    window: HWND,
    cell: &RefCell<LocationWindow>,
    (requested, mode): (folder::Row, Option<Mode>),
) {
    use super::dialogs::{AppChoice, AppPickerScope, choose_app};
    let (row, entries, selected, file_name) = {
        let Ok(state) = cell.try_borrow() else {
            return;
        };
        let Some(row) = state.selected_row() else {
            return;
        };
        if requested != row {
            folder_status(
                window,
                "The protected file changed. Select it again before opening.",
            );
            return;
        }
        if !state.has_app_choices() || state.folder_open.is_some() {
            folder_status(window, "No other approved app is available for this file.");
            return;
        }
        let Some(name) = state.selected_file_name() else {
            return;
        };
        (
            row,
            state.apps.clone(),
            state.selected_profile,
            Zeroizing::new(name.to_vec()),
        )
    };
    let owner = std::ptr::from_ref(cell).addr() as isize;
    let active = || {
        // SAFETY: The metadata timer can destroy the owner during the modal dialog.
        (unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) }) == owner
            && cell.try_borrow().is_ok_and(|state| {
                state.selected_row() == Some(row)
                    && state.folder_open.is_none()
                    && state.apps_confirmed
                    && state.apps == entries
            })
    };
    let eligible = entries
        .iter()
        .filter(|app| mode != Some(Mode::Edit) || app.edit_granted)
        .cloned()
        .collect::<Vec<_>>();
    if eligible.is_empty() {
        return;
    }
    let mut start = 0;
    loop {
        let end = (start + profiles::PAGE_LIMIT).min(eligible.len());
        let page = profiles::Page {
            entries: eligible[start..end].to_vec(),
            more: end < eligible.len(),
        };
        let choice = choose_app(
            window,
            &page,
            AppPickerScope {
                file_name: Some(&file_name),
                mode,
                selected,
                metadata: false,
                resuming: false,
                can_return: start != 0,
            },
            active,
        );
        // SAFETY: The modal loop may have destroyed the owner after revocation.
        if !active() {
            return;
        }
        let Ok(mut state) = cell.try_borrow_mut() else {
            return;
        };
        match choice {
            Ok(Some(AppChoice::Profile(profile))) => {
                state.selected_profile = Some(profile);
                state.update_open_buttons(window);
                if mode == Some(Mode::Edit) {
                    drop(state);
                    request_folder_edit(window, cell);
                } else if let Some(app) = state.selected_app() {
                    let mode = mode.unwrap_or_else(|| preferred_folder_mode(app));
                    state.open_selected(window, mode, false);
                }
                return;
            }
            Ok(Some(AppChoice::NextPage)) if page.more => start = end,
            Ok(Some(AppChoice::FirstPage)) => start = 0,
            Err(reason) => {
                folder_status(window, reason);
                return;
            }
            _ => return,
        }
    }
}

fn request_folder_edit(window: HWND, cell: &RefCell<LocationWindow>) {
    let (row, app, file_name) = {
        let Ok(mut state) = cell.try_borrow_mut() else {
            return;
        };
        let Some(row) = state.selected_row() else {
            return;
        };
        if state.folder_open.is_some() {
            return;
        }
        let Some(app) = state.selected_app().filter(|app| app.edit_granted).cloned() else {
            let can_choose =
                state.has_app_choices() && state.apps.iter().any(|app| app.edit_granted);
            drop(state);
            if can_choose {
                choose_folder_app_for(window, cell, (row, Some(Mode::Edit)));
            }
            return;
        };
        if !app.checkpoint_resume {
            state.open_selected(window, Mode::Edit, false);
            return;
        }
        let Some(file_name) = state.selected_file_name() else {
            return;
        };
        (row, app, Zeroizing::new(file_name.to_vec()))
    };

    let owner = std::ptr::from_ref(cell);
    let choice = super::dialogs::choose_edit_source(window, &app, Some(&file_name));
    drop(file_name);
    // SAFETY: A modal loop may close the folder after revocation. Only borrow
    // the state associated with the original live window after it returns.
    let current =
        unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *const RefCell<LocationWindow>;
    if current != owner {
        return;
    }
    // SAFETY: This window still owns the same live state after the modal dialog.
    let Some(state) = (unsafe { current.as_ref() }) else {
        return;
    };
    let choice = match choice {
        Ok(Some(choice)) => choice,
        Ok(None) => return,
        Err(reason) => {
            folder_status(window, reason);
            return;
        }
    };
    if let Ok(mut state) = state.try_borrow_mut()
        && state.selected_row() == Some(row)
        && state.selected_app() == Some(&app)
    {
        state.open_selected(
            window,
            Mode::Edit,
            matches!(choice, super::dialogs::EditSource::Checkpoint),
        );
    }
}

fn show_folder_save_options(window: HWND, cell: &RefCell<LocationWindow>) {
    use folder::selection::{StatusKind, StatusRequest};

    let Some(navigation) = cell.try_borrow().ok().and_then(|state| {
        let file = state.displayed_folder_file()?;
        (file.last_status.state == OpenState::SaveBlockedByProtection).then_some(file.navigation)
    }) else {
        return;
    };
    let owner = std::ptr::from_ref(cell);
    let request = || {
        // SAFETY: The modal loop may close the window. Only the live owner can query its session.
        let current =
            unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *const RefCell<LocationWindow>;
        if current != owner {
            return None;
        }
        let mut state = cell.try_borrow_mut().ok()?;
        if state.displayed_folder_file()?.navigation != navigation {
            return None;
        }
        let status = StatusRequest {
            id: request_id().ok()?,
            session: state.session,
            navigation,
            kind: StatusKind::ObserveWithSave,
        };
        state
            .client
            .folder_navigation_status(status, Instant::now() + Duration::from_millis(750))
            .ok()?
            .ok()
            .map(|outcome| outcome.state)
    };
    super::dialogs::show_save_protection(window, false, request);
}

fn show_folder_session(window: HWND, cell: &RefCell<LocationWindow>) {
    let Some((navigation, snapshot, file_name)) = cell.try_borrow().ok().and_then(|state| {
        let monitor = state.active_folder_session()?;
        let details = state.details.as_ref()?;
        let name = details.rows.iter().find(|row| {
            row.selection
                .is_some_and(|selection| selection.resource == monitor.resource)
        });
        Some((
            monitor.navigation,
            details.navigation_snapshot?,
            name.map(|row| Zeroizing::new(row.name.to_vec())),
        ))
    }) else {
        return;
    };
    let owner = std::ptr::from_ref(cell);
    let active = || {
        // SAFETY: The parent can close in its session timer while the dialog is running.
        let current =
            unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *const RefCell<LocationWindow>;
        current == owner
            && cell.try_borrow().is_ok_and(|state| {
                state
                    .details
                    .as_ref()
                    .and_then(|details| details.navigation_snapshot)
                    == Some(snapshot)
                    && state
                        .active_folder_session()
                        .is_some_and(|monitor| monitor.navigation == navigation)
            })
    };
    let action = super::dialogs::show_active_session(
        window,
        file_name.as_ref().map(|name| name.as_slice()),
        active,
    );
    if matches!(action, Some(super::dialogs::ActiveSessionAction::Lock))
        && active()
        && let Ok(mut state) = cell.try_borrow_mut()
    {
        state.lock_folder_navigation(window, navigation);
    }
}

fn folder_file_status(state: OpenState) -> &'static str {
    match state {
        OpenState::Active => "Protected app session active.",
        OpenState::SavePaused => "Saving is paused because vault storage limits were reached.",
        OpenState::SaveBlockedByProtection => {
            "Endpoint protection paused this save. Open Save options for help retrying."
        }
        OpenState::SaveUnconfirmed => {
            "Save outcome unconfirmed. Reopen the file to check the vault version."
        }
        OpenState::KeyMonitoringNeeded => super::enrollment::association_needed(),
        OpenState::CheckpointUnavailable => {
            "No checkpoint is available for the current version. Choose Open saved version to continue."
        }
        state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges) => {
            super::enrollment::key_removed_message(state)
        }
        OpenState::UnsavedChangesDiscarded => {
            "The protected session ended. Unsaved changes were discarded."
        }
        OpenState::ShareAccessRevoked => "The vault owner revoked access to this file.",
        OpenState::ShareAccessRevokedWithUnsavedChanges => {
            "The vault owner revoked file access. Unsaved changes were discarded."
        }
        OpenState::SaveBusy => "The vault is busy. Try saving again from the protected app.",
        OpenState::Reverifying => "Verify with your security key to keep this file open.",
        OpenState::ReverificationEnded => {
            "Verification ended and access was revoked. Reopen the file to verify again."
        }
        OpenState::Revoking => "The service is closing the protected session…",
        OpenState::IntegrityFailed => "The file failed its integrity check.",
        _ if state.is_terminal() => "The protected app session ended.",
        _ => "Waiting for the approved app…",
    }
}

fn show_folder_file_status(
    window: HWND,
    message: &str,
    last_save: Option<VersionId>,
    reduced_desktop_protection: bool,
    unencrypted_companion_profile: bool,
) {
    let mut status = if unencrypted_companion_profile {
        format!("{}\n{message}", appearance::HOME_PROFILE_STATUS)
    } else {
        message.to_owned()
    };
    if reduced_desktop_protection {
        status.push_str("\nReduced protection · Windows desktop");
    }
    if last_save.is_some() {
        status.push_str("\nA prior save was confirmed for this session.");
    }
    folder_status(window, &status);
}

fn breadcrumb(parents: &[&str]) -> Zeroizing<Vec<u16>> {
    let separator = "  ›  ";
    let capacity = parents
        .iter()
        .map(|name| name.len() + separator.len())
        .sum::<usize>();
    let mut folder = Zeroizing::new(String::with_capacity("Mexasafe".len() + capacity));
    folder.push_str("Mexasafe");
    for component in parents {
        folder.push_str(separator);
        folder.push_str(component);
    }
    protected_text(&folder)
}

fn file_row(name: &str, length: u64) -> Result<FileRow, ()> {
    let mut size = Zeroizing::new(String::with_capacity(26));
    write!(size, "{length} bytes").map_err(|_| ())?;
    Ok(FileRow {
        name: protected_text(name),
        size: protected_text(&size),
        selection: None,
        child: None,
        retained: None,
        version_date: Zeroizing::new(Vec::new()),
    })
}

fn folder_size_label(length: u64) -> Zeroizing<Vec<u16>> {
    let mut value = length as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB", "PB", "EB"] {
        if value < 1000.0 {
            break;
        }
        value /= 1000.0;
        unit = next;
    }
    let precision =
        usize::from(unit != "B" && value < 10.0 && (value * 10.0).round() % 10.0 != 0.0);
    let label = Zeroizing::new(format!("{value:.precision$} {unit}"));
    protected_text(&label)
}

fn version_label(version: VersionId) -> Zeroizing<String> {
    Zeroizing::new(format!("{:032x}", u128::from_be_bytes(version.0)))
}

fn history_date_label(created_at: Option<std::num::NonZeroU64>) -> Zeroizing<Vec<u16>> {
    let Some(date) = created_at.and_then(|date| super::dialogs::activity_time(date.get())) else {
        return protected_text("Date unavailable");
    };
    let date = Zeroizing::new(date);
    let mut label = protected_text(&date);
    label.extend(" UTC".encode_utf16());
    label
}

fn review_file_apps(window: HWND, state: &RefCell<LocationWindow>) {
    use super::dialogs::{SharedAppChoice, choose_review_app, task_dialog};
    use document::app_policy::{Detail, Endpoint, VerificationIssue};

    let mut after = None;
    loop {
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the app policy request.");
            return;
        };
        let response = {
            let mut state = state.borrow_mut();
            if state.removed_mode || state.file_action_pending.is_some() {
                return;
            }
            let request = document::app_policy::Request {
                id,
                session: state.session,
                after,
                detail: Detail::Integration,
            };
            state
                .client
                .review_application_policy(request, Instant::now() + Duration::from_secs(2))
        };
        let page = match response {
            Ok(Ok(page)) if !page.entries.is_empty() => page,
            Ok(Ok(_)) => {
                folder_status(window, "No content app is configured for this file.");
                return;
            }
            Ok(Err(Refusal::Denied)) => {
                folder_status(
                    window,
                    "App policy review requires an administrator grant for this file.",
                );
                return;
            }
            _ => {
                folder_status(window, "The service could not confirm the app policy.");
                return;
            }
        };
        let choice = choose_review_app(window, &page);
        // SAFETY: The modal dialog can process the session timer and destroy the
        // owner window. Check the same window state before proceeding.
        if unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } != std::ptr::from_ref(state) as isize
        {
            return;
        }
        match choice {
            Ok(Some(SharedAppChoice::Profile(profile))) => {
                let Some(entry) = page.entries.iter().find(|entry| entry.profile == profile) else {
                    return;
                };
                let mut identifier = String::with_capacity(32);
                for byte in profile.0 {
                    let _ = write!(identifier, "{byte:02x}");
                }
                let mode = if entry.editable {
                    "View and edit"
                } else {
                    "View"
                };
                let status = match entry.issue {
                    Some(VerificationIssue::ProfileIncomplete) => {
                        "The profile needs a verified build and a supported protected endpoint."
                    }
                    Some(VerificationIssue::ImageMissing) => {
                        "The approved executable is missing from its configured location."
                    }
                    Some(VerificationIssue::ImageChanged) => {
                        "The installed build differs from the approved build. Verify the installed version before approving it."
                    }
                    Some(VerificationIssue::ImageUnverified) => {
                        "The service could not securely open or check the executable."
                    }
                    Some(VerificationIssue::PublisherUnverified) => {
                        "The service could not verify the executable's configured publisher signature."
                    }
                    Some(VerificationIssue::DependencyUnverified) => {
                        "A required application component could not be verified."
                    }
                    Some(VerificationIssue::WorkspaceUnavailable) => {
                        "Mexasafe could not prepare a protected place to open files with this program."
                    }
                    None if entry.verified => {
                        "The installed profile passed startup verification and is configured for this file. The service checks the app, the caller's access, and hardware-key approval at each protected open."
                    }
                    None => {
                        "The installed profile is unavailable. Check its deployment and rerun app verification."
                    }
                };
                let mut content = format!(
                    "{}\nProfile {identifier}\nConfigured access  {mode}",
                    entry.label
                );
                if let Some(integration) = entry.integration {
                    let endpoint = match integration.endpoint {
                        Endpoint::Unspecified => "No protected connection configured",
                        Endpoint::Broker => "Mexasafe app protocol",
                        Endpoint::ReadHandle => "Protected read handle",
                        Endpoint::ReadHandleWithWriteBack => {
                            "Protected read handle with mediated saves"
                        }
                        Endpoint::NamedWorkspace => "Protected working copy",
                    };
                    let _ = write!(content, "\nProtected connection  {endpoint}",);
                    if integration.endpoint != Endpoint::Unspecified {
                        let _ = write!(
                            content,
                            "\nProfile transfer limit  {} bytes",
                            integration.transfer_limit,
                        );
                    }
                }
                let _ = write!(content, "\n\n{status}");
                let _ = task_dialog(
                    window,
                    w!("Mexasafe · App details"),
                    w!("App details"),
                    &content,
                    &[],
                    true,
                );
                return;
            }
            Ok(Some(SharedAppChoice::NextPage)) if page.more => {
                after = page.entries.last().map(|entry| entry.profile);
            }
            Ok(_) => return,
            Err(reason) => {
                folder_status(window, reason);
                return;
            }
        }
    }
}

fn request_file_export(window: HWND, state: &RefCell<LocationWindow>) {
    let Some(selection @ (session, version)) = state.borrow().export_selection() else {
        return;
    };
    let destination = super::dialogs::enter_export_destination(window);
    // SAFETY: The modal dialog can process the session timer and destroy the owner.
    if unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } != std::ptr::from_ref(state) as isize {
        return;
    }
    let destination = match destination {
        Ok(Some(path)) => path,
        Ok(None) => return,
        Err(reason) => {
            folder_status(window, reason);
            return;
        }
    };
    let mut state = state.borrow_mut();
    if state.export_selection() != Some(selection) {
        return;
    }
    let Ok(id) = request_id() else {
        folder_status(window, "Could not prepare the export request.");
        return;
    };
    let request = export_request::Request {
        id,
        session,
        action: export_request::Action::Start {
            version,
            destination: &destination,
        },
    };
    let result = state
        .client
        .request_file_export(request, Instant::now() + Duration::from_secs(2));
    let now = Instant::now();
    let message = match result {
        Ok(Ok(_)) => {
            state.export_pending = Some((
                id,
                now + Duration::from_secs(1),
                now + Duration::from_secs(65),
            ));
            "Export pending. Review the file and destination in the hardware prompt."
        }
        Ok(Err(Refusal::Denied)) => {
            folder_status(
                window,
                "Export denied. Confirm your export grant and reopen file details.",
            );
            return;
        }
        Ok(Err(Refusal::Unavailable)) => {
            state.export_pending = Some((
                id,
                now + Duration::from_secs(1),
                now + Duration::from_secs(65),
            ));
            "Export request unconfirmed. Mexasafe is checking the original receipt."
        }
        Err(_) => "Export request unconfirmed. Check the original receipt before retrying.",
    };
    show_export_ticket(window, id, message);
    state.update_history_buttons(window);
}

fn show_export_ticket(window: HWND, ticket: RequestId, message: &str) {
    folder_status(
        window,
        &format!(
            "{message}\nExport ticket {:032x}",
            u128::from_be_bytes(ticket.0)
        ),
    );
}

fn request_history_preview(window: HWND, state: &RefCell<LocationWindow>, row: Option<usize>) {
    use super::dialogs::{SharedAppChoice, choose_preview_app};

    let Some(selection @ (session, current, retained)) = state.borrow().preview_selection(row)
    else {
        return;
    };
    let mut after = None;
    let profile = loop {
        let Ok(id) = request_id() else {
            folder_status(window, "Could not prepare the preview request.");
            return;
        };
        let request = history_preview::ListProfiles {
            id,
            session,
            current,
            retained,
            after,
        };
        let page = state
            .borrow_mut()
            .client
            .history_preview_profiles(request, Instant::now() + Duration::from_secs(2));
        let page = match page {
            Ok(Ok(page)) if !page.entries.is_empty() => page,
            Ok(Ok(_)) => {
                folder_status(window, "No approved app can preview this version.");
                return;
            }
            Ok(Err(Refusal::Denied)) => {
                folder_status(
                    window,
                    "Preview access could not be confirmed. Reload History to check again.",
                );
                return;
            }
            _ => {
                folder_status(window, "Could not check approved apps. Try again.");
                return;
            }
        };
        if after.is_none() && page.entries.len() == 1 && !page.more {
            break page.entries[0].profile;
        }
        let choice = choose_preview_app(window, &page);
        // The picker processes the window timer while it is open.
        if state.borrow().preview_selection(row) != Some(selection) {
            return;
        }
        match choice {
            Ok(Some(SharedAppChoice::Profile(profile))) => break profile,
            Ok(Some(SharedAppChoice::NextPage)) if page.more => {
                after = page.entries.last().map(|entry| entry.profile);
            }
            _ => return,
        }
    };
    let Ok(id) = request_id() else {
        folder_status(window, "Could not prepare the preview request.");
        return;
    };
    let request = history_preview::Request {
        id,
        session,
        current,
        retained,
        profile,
    };
    let mut state = state.borrow_mut();
    let result = state
        .client
        .request_history_preview(request, Instant::now() + Duration::from_secs(2));
    folder_status(
        window,
        match result.map(|reply| reply.outcome) {
            Ok(Ok(session)) => {
                state.preview = Some(HistoryPreviewStatus {
                    receipt: OpenReceipt {
                        request: id,
                        session,
                    },
                    state: OpenState::Pending,
                    next_poll: Instant::now(),
                });
                "Follow the hardware-key prompt to open the read-only preview."
            }
            Ok(Err(Refusal::Denied)) => "Preview access changed. Reload History to check again.",
            _ => "The preview request could not be confirmed.",
        },
    );
    state.update_history_buttons(window);
}

fn load_history(
    client: &mut Client,
    session: SessionId,
    removed: bool,
    after: Option<[u8; 16]>,
    expected: Option<VersionId>,
    deadline: Instant,
) -> Result<HistoryView, ()> {
    let command = if removed {
        document::Command::RemovedHistory {
            after,
            include_restore: true,
            include_dates: true,
        }
    } else {
        document::Command::History {
            after,
            include_restore: true,
            include_dates: true,
        }
    };
    let request = document::Request {
        id: request_id()?,
        session,
        command,
    };
    client
        .call_document(&request, deadline, |response| {
            let (base, next, versions, can_restore, dates) = match response.outcome {
                Ok(document::Success::HistoryPage {
                    current,
                    next,
                    versions,
                    can_restore,
                    dates,
                }) => (Some(current), next, versions, can_restore, dates),
                Ok(document::Success::RemovedHistoryPage {
                    removed,
                    next,
                    versions,
                    can_restore,
                    dates,
                }) => (removed, next, versions, can_restore, dates),
                _ => return Err(()),
            };
            if expected.is_some_and(|expected| base != Some(expected)) {
                return Err(());
            }
            let dates = dates.ok_or(())?;
            let rows = versions
                .iter()
                .zip(dates.rows)
                .map(|(entry, created_at)| {
                    let mut row = file_row(&version_label(entry.version), entry.length)?;
                    row.retained = Some(entry.version);
                    row.version_date = history_date_label(created_at);
                    Ok(row)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(HistoryView {
                base,
                base_date: history_date_label(dates.base),
                base_label: base.map_or_else(
                    || Zeroizing::new(Vec::new()),
                    |version| protected_text(&version_label(version)),
                ),
                next,
                rows,
                can_restore,
            })
        })
        .map_err(|_| ())?
}

fn load_file(
    client: &mut Client,
    session: SessionId,
    deadline: Instant,
) -> Result<Option<FileDetails>, ()> {
    let request = document::Request {
        id: request_id()?,
        session,
        command: document::Command::DetailsActions,
    };
    client
        .call_document(&request, deadline, |response| {
            let (version, length, components, can_delete) = match response.outcome {
                Ok(document::Success::Described {
                    version,
                    length,
                    components,
                    can_delete,
                }) => (version, length, components, can_delete),
                Err(document::Failure::Unavailable) => return Ok(None),
                _ => return Err(()),
            };
            let (name, parents) = components.split_last().ok_or(())?;
            Ok(Some(FileDetails {
                folder: breadcrumb(parents),
                rows: vec![file_row(name, length)?],
                version: Some(protected_text(&version_label(version))),
                current_version: Some(version),
                navigation_snapshot: None,
                can_request_parent: false,
                can_request_child: false,
                delete_version: can_delete.then_some(version),
            }))
        })
        .map_err(|_| ())?
}

fn load_folder(
    client: &mut Client,
    session: SessionId,
    deadline: Instant,
) -> Result<Option<FileDetails>, ()> {
    let mut after = None;
    let mut children: Vec<FileRow> = Vec::new();
    let mut details = FileDetails::empty();
    loop {
        let request = folder::Request {
            id: request_id()?,
            session,
            after,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: true,
        };
        let state = client
            .call_folder(request, deadline, |response| {
                let page = match response {
                    Ok(page) => page,
                    Err(folder::Failure::AccessDenied) if after.is_none() => return Ok(None),
                    Err(failure) => return Err(failure),
                };
                let folder = breadcrumb(&page.parents);
                if after.is_none() {
                    details.folder = folder;
                    details.navigation_snapshot = Some(page.snapshot);
                    details.can_request_parent = page.can_request_parent;
                    details.can_request_child = page.can_request_child;
                } else if details.folder != folder
                    || details.navigation_snapshot != Some(page.snapshot)
                    || details.can_request_parent != page.can_request_parent
                    || details.can_request_child != page.can_request_child
                {
                    return Err(folder::Failure::StaleSnapshot);
                }
                for file in &page.files {
                    if !children.is_empty() {
                        return Err(folder::Failure::StaleSnapshot);
                    }
                    let mut row = file_row(file.name, file.length)
                        .map_err(|_| folder::Failure::StaleSnapshot)?;
                    row.size = folder_size_label(file.length);
                    row.version_date = history_date_label(file.created_at);
                    row.selection = Some(folder::Row {
                        session,
                        snapshot: page.snapshot,
                        resource: file.resource,
                        version: file.version,
                    });
                    details.rows.push(row);
                }
                for &name in &page.children {
                    if children.len() == folder::MAX_CHILDREN
                        || children
                            .last()
                            .and_then(|row| row.child.as_ref())
                            .is_some_and(|previous| previous.as_str() >= name)
                    {
                        return Err(folder::Failure::StaleSnapshot);
                    }
                    children.push(FileRow {
                        name: protected_text(name),
                        size: Zeroizing::new(Vec::new()),
                        selection: None,
                        child: Some(Zeroizing::new(name.to_owned())),
                        retained: None,
                        version_date: Zeroizing::new(Vec::new()),
                    });
                }
                Ok(Some(request.next(&page)))
            })
            .map_err(|_| ())?;
        match state {
            Err(folder::Failure::Unavailable)
                if after.is_none() && Instant::now() + Duration::from_millis(200) < deadline =>
            {
                thread::sleep(Duration::from_millis(200));
            }
            Err(_) => return Err(()),
            Ok(None) => return Ok(None),
            Ok(Some(None)) => {
                children.append(&mut details.rows);
                details.rows = children;
                return Ok(Some(details));
            }
            Ok(Some(cursor)) => after = cursor,
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires an installed software-key folder session in the disposable Office VM"]
fn installed_office_approved_file_opens() {
    use vault_protocol::{
        broker::Mode,
        folder::{applications, selection},
    };

    // ADR 0776: use the actual restricted folder peer and its approved-row protocol.
    let mut location = LocationWindow::connect().expect("connect the protected folder worker");
    assert!(location.folder_mode);
    let details = location.details.as_ref().expect("approved folder list");
    let snapshot = details
        .navigation_snapshot
        .expect("presentable folder snapshot");
    let selections: Vec<_> = details
        .rows
        .iter()
        .filter_map(|row| row.selection)
        .collect();
    assert_eq!(selections.len(), 2);
    let deadline = Instant::now() + Duration::from_secs(30);
    location
        .client
        .confirm_folder_presented(
            selection::Presentation {
                id: request_id().unwrap(),
                session: location.session,
                snapshot,
            },
            deadline,
        )
        .unwrap()
        .unwrap();

    for (resource, profile) in [(7, 0x11), (8, 0x12)] {
        let row = *selections
            .iter()
            .find(|row| row.resource.0 == [resource; 16])
            .unwrap();
        let profile = vault_protocol::ProfileId([profile; 16]);
        let available = location
            .client
            .approved_folder_applications(
                applications::Request {
                    id: request_id().unwrap(),
                    row,
                    after: None,
                },
                deadline,
            )
            .unwrap()
            .unwrap();
        assert!(
            available
                .entries
                .iter()
                .any(|entry| entry.profile == profile && entry.edit_granted)
        );
        let id = request_id().unwrap();
        location
            .client
            .select_approved_folder_file(
                selection::Request {
                    id,
                    session: row.session,
                    snapshot: row.snapshot,
                    resource: row.resource,
                    version: row.version,
                    profile,
                    mode: Mode::Edit,
                    resume_checkpoint: false,
                },
                deadline,
            )
            .unwrap()
            .unwrap();
        loop {
            let status = location
                .client
                .folder_navigation_status(
                    selection::StatusRequest {
                        id: request_id().unwrap(),
                        session: row.session,
                        navigation: id,
                        kind: selection::StatusKind::ObserveWithSave,
                    },
                    deadline,
                )
                .unwrap()
                .unwrap();
            if status.state == OpenState::Active {
                break;
            }
            assert!(
                !status.state.is_terminal() && Instant::now() < deadline,
                "approved Office file session ended or timed out at {:?}",
                status.state
            );
            thread::sleep(Duration::from_millis(150));
        }
        if resource == 7 {
            // Let the VM console observer see Word before Excel takes focus.
            thread::sleep(Duration::from_secs(8));
        }
    }
    thread::sleep(Duration::from_secs(60));
}

fn request_id() -> Result<RequestId, ()> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    if bytes == [0; 16] {
        return Err(());
    }
    Ok(RequestId(bytes))
}

fn session_active(client: &mut Client, session: SessionId, deadline: Instant) -> Result<bool, ()> {
    let reply = client
        .call(
            &Request {
                version: PROTOCOL_VERSION,
                id: request_id()?,
                command: Command::SessionStatus { session },
            },
            deadline,
        )
        .map_err(|_| ())?;
    match reply.outcome {
        Ok(Success::SessionActive) => Ok(true),
        Ok(Success::AwaitingApproval) => Ok(false),
        _ => Err(()),
    }
}

pub(super) fn run() -> ExitCode {
    let Ok(location) = LocationWindow::connect() else {
        return ExitCode::FAILURE;
    };
    let state = RefCell::new(location);
    let folder = state.borrow().is_folder();
    let class = w!("MexasafeRestrictedLocation");
    // SAFETY: The window and its loop run on this thread. The borrowed state
    // outlives the window and all callbacks.
    unsafe {
        let instance = GetModuleHandleW(null());
        let descriptor = WNDCLASSW {
            style: if folder { CS_DBLCLKS } else { 0 },
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (1 + COLOR_WINDOW) as _,
            lpszClassName: class,
            ..Default::default()
        };
        if RegisterClassW(&descriptor) == 0 {
            return ExitCode::FAILURE;
        }
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class,
            if folder {
                w!("Mexasafe · Local vault")
            } else {
                w!("Mexasafe Protected Metadata")
            },
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            if folder { 718 } else { 620 },
            530,
            null_mut(),
            null_mut(),
            instance,
            (&raw const state).cast(),
        );
        if window.is_null() {
            return ExitCode::FAILURE;
        }
        appearance::initialize();
        let controls_ready = if folder {
            build_folder_controls(window, instance)
        } else {
            build_file_controls(window, instance)
        };
        if !controls_ready {
            DestroyWindow(window);
            return ExitCode::FAILURE;
        }
        if folder {
            state.borrow().update_open_buttons(window);
        } else {
            let mut state = state.borrow_mut();
            if state.removed_mode {
                let message = state.history_status(true);
                state.update_history(window, message);
            } else {
                state.update_history_buttons(window);
            }
        }
        if SetTimer(window, CHECK_TIMER, CHECK_INTERVAL_MS, None) == 0 {
            DestroyWindow(window);
            return ExitCode::FAILURE;
        }
        ShowWindow(window, SW_SHOW);
        if folder && IsWindowVisible(window) != 0 {
            UpdateWindow(window);
            let mut location = state.borrow_mut();
            if let Some(snapshot) = location
                .details
                .as_ref()
                .and_then(|details| details.navigation_snapshot)
                && let Ok(id) = request_id()
            {
                let request = folder::selection::Presentation {
                    id,
                    session: location.session,
                    snapshot,
                };
                let _ = location
                    .client
                    .confirm_folder_presented(request, Instant::now() + Duration::from_secs(1));
            }
        }
        let mut message = MSG::default();
        loop {
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => {
                    DestroyWindow(window);
                    return ExitCode::FAILURE;
                }
                0 => return ExitCode::SUCCESS,
                _ if folder
                    && message.message == WM_SYSKEYDOWN
                    && message.wParam as u16 == VK_UP
                    && message.lParam & (1 << 29) != 0
                    && (message.hwnd == window || IsChild(window, message.hwnd) != 0) =>
                {
                    if message.lParam & (1 << 30) == 0 {
                        SendMessageW(window, WM_COMMAND, OPEN_PARENT as usize, 0);
                    }
                }
                _ if IsDialogMessageW(window, &message) != 0 => (),
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        }
    }
}

fn build_file_controls(window: HWND, instance: HINSTANCE) -> bool {
    let controls = [
        (
            REVIEW_STORAGE,
            w!("BUTTON"),
            w!("Review storage"),
            WS_VISIBLE | WS_TABSTOP,
        ),
        (
            REVIEW_RETENTION,
            w!("BUTTON"),
            w!("History and retention"),
            WS_VISIBLE | WS_TABSTOP,
        ),
        (
            APP_POLICY,
            w!("BUTTON"),
            w!("App requirements"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED,
        ),
        (
            EXPORT_COPY,
            w!("BUTTON"),
            w!("Export a copy…"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED,
        ),
        (
            OPEN_HISTORY,
            w!("BUTTON"),
            w!("Version history"),
            WS_VISIBLE | WS_TABSTOP,
        ),
        (
            NEXT_HISTORY,
            w!("BUTTON"),
            w!("Older versions"),
            WS_TABSTOP | WS_DISABLED,
        ),
        (
            PREVIEW_VERSION,
            w!("BUTTON"),
            w!("Close preview"),
            WS_TABSTOP | WS_DISABLED,
        ),
        (
            REQUEST_DELETE,
            w!("BUTTON"),
            w!("Delete from vault"),
            WS_TABSTOP | WS_DISABLED,
        ),
        (
            APP_STATUS,
            w!("STATIC"),
            w!(""),
            WS_VISIBLE | windows_sys::Win32::System::SystemServices::SS_NOPREFIX,
        ),
    ];
    if !create_controls(window, instance, &controls) || !build_history_actions(window, instance) {
        return false;
    }
    position_file_controls(window, false);
    true
}

fn build_history_actions(window: HWND, instance: HINSTANCE) -> bool {
    if !create_controls(
        window,
        instance,
        &[(PREVIEW_CURRENT, w!("BUTTON"), w!("Preview"), WS_TABSTOP)],
    ) {
        return false;
    }
    // SAFETY: The child button and the appearance font live on this thread.
    unsafe {
        SendMessageW(
            GetDlgItem(window, PREVIEW_CURRENT),
            WM_SETFONT,
            appearance::font(false, false) as WPARAM,
            0,
        );
    }
    (0..document::HISTORY_PAGE_VERSIONS as i32).all(|index| {
        let created = create_controls(
            window,
            instance,
            &[
                (
                    HISTORY_PREVIEW_FIRST + index,
                    w!("BUTTON"),
                    w!("Preview"),
                    WS_TABSTOP,
                ),
                (
                    HISTORY_RESTORE_FIRST + index,
                    w!("BUTTON"),
                    w!("Request restore"),
                    WS_TABSTOP | BS_OWNERDRAW as u32,
                ),
            ],
        );
        if created {
            // SAFETY: The child buttons and the window's appearance font live on this thread.
            unsafe {
                for first in [HISTORY_PREVIEW_FIRST, HISTORY_RESTORE_FIRST] {
                    SendMessageW(
                        GetDlgItem(window, first + index),
                        WM_SETFONT,
                        appearance::font(false, false) as WPARAM,
                        0,
                    );
                }
            }
        }
        created
    })
}

fn build_folder_controls(window: HWND, instance: HINSTANCE) -> bool {
    let controls = [
        (
            FOLDER_KEY_STATUS,
            w!("STATIC"),
            w!("✓ Key verified"),
            WS_VISIBLE | windows_sys::Win32::System::SystemServices::SS_NOPREFIX,
        ),
        (
            OPEN_PARENT,
            w!("BUTTON"),
            w!("Up"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED,
        ),
        (
            FOLDER_IMPORT,
            w!("BUTTON"),
            w!("Import files…"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED,
        ),
        (
            FOLDER_MANAGE,
            w!("BUTTON"),
            w!("Manage vault"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
        ),
        (
            OPEN_SPLIT,
            w!("BUTTON"),
            w!("Open"),
            WS_TABSTOP | BS_SPLITBUTTON as u32,
        ),
        (
            EDIT_FILE,
            w!("BUTTON"),
            w!("Open for editing"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
        ),
        (
            OPEN_FILE,
            w!("BUTTON"),
            w!("Open"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
        ),
        (
            APP_STATUS,
            w!("STATIC"),
            w!("Select a file or subfolder."),
            WS_VISIBLE | windows_sys::Win32::System::SystemServices::SS_NOPREFIX,
        ),
        (
            REFRESH_FOLDER,
            w!("BUTTON"),
            w!("Refresh"),
            WS_VISIBLE | WS_TABSTOP,
        ),
        (
            CLOSE_FOLDER,
            w!("BUTTON"),
            w!("Lock names"),
            WS_VISIBLE | WS_TABSTOP,
        ),
        (
            APP_REQUIREMENTS,
            w!("BUTTON"),
            w!("View app requirements"),
            WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
        ),
        (
            CANCEL_FOLDER_OPEN,
            w!("BUTTON"),
            w!("Cancel open"),
            WS_TABSTOP,
        ),
        (
            LOCK_FOLDER_FILE,
            w!("BUTTON"),
            w!("Lock active file"),
            WS_TABSTOP,
        ),
        (
            FOLDER_SAVE_OPTIONS,
            w!("BUTTON"),
            w!("Save options…"),
            WS_TABSTOP,
        ),
        (
            FOLDER_SESSION_DETAILS,
            w!("BUTTON"),
            w!("Session details…"),
            WS_TABSTOP,
        ),
    ];
    if !create_controls(window, instance, &controls) {
        return false;
    }
    // SAFETY: The controls use the fonts until the restricted window is destroyed.
    unsafe {
        appearance::set_split_button_width(GetDlgItem(window, OPEN_SPLIT));
        for &(id, _, _, _) in &controls {
            SendMessageW(
                GetDlgItem(window, id),
                WM_SETFONT,
                appearance::font(false, false) as WPARAM,
                1,
            );
        }
    }
    position_folder_controls(window);
    true
}

fn create_controls(
    window: HWND,
    instance: HINSTANCE,
    controls: &[(i32, *const u16, *const u16, u32)],
) -> bool {
    // SAFETY: Child labels and classes are terminated, and the parent is live.
    unsafe {
        for &(id, class, text, style) in controls {
            if CreateWindowExW(
                0,
                class,
                text,
                WS_CHILD | WS_CLIPSIBLINGS | style,
                0,
                0,
                0,
                0,
                window,
                id as usize as _,
                instance,
                null(),
            )
            .is_null()
            {
                return false;
            }
        }
    }
    true
}

fn position_file_controls(window: HWND, history: bool) {
    let mut area = RECT::default();
    // SAFETY: These controls belong to the metadata window.
    unsafe {
        if GetClientRect(window, &mut area) == 0 {
            return;
        }
        if history {
            let top = (area.bottom - HISTORY_FOOTER_HEIGHT + 4).max(0);
            MoveWindow(
                GetDlgItem(window, APP_STATUS),
                20,
                top,
                area.right - 40,
                46,
                1,
            );
            for (id, x, width) in [
                (OPEN_HISTORY, 20, 156),
                (NEXT_HISTORY, 184, 136),
                (PREVIEW_VERSION, area.right - 156, 136),
            ] {
                MoveWindow(GetDlgItem(window, id), x, top + 50, width, 28, 1);
            }
            return;
        }
        let top = (area.bottom - FILE_FOOTER_HEIGHT + 4).max(0);
        MoveWindow(
            GetDlgItem(window, APP_STATUS),
            20,
            top,
            (area.right - 40).max(1),
            48,
            1,
        );
        MoveWindow(GetDlgItem(window, REVIEW_STORAGE), 20, top + 50, 156, 28, 1);
        MoveWindow(GetDlgItem(window, APP_POLICY), 328, top + 50, 136, 28, 1);
        MoveWindow(
            GetDlgItem(window, PREVIEW_VERSION),
            184,
            top + 50,
            136,
            28,
            1,
        );
        MoveWindow(GetDlgItem(window, OPEN_HISTORY), 20, top + 82, 156, 28, 1);
        MoveWindow(GetDlgItem(window, EXPORT_COPY), 20, top + 114, 156, 28, 1);
        MoveWindow(
            GetDlgItem(window, REVIEW_RETENTION),
            184,
            top + 114,
            156,
            28,
            1,
        );
        MoveWindow(GetDlgItem(window, NEXT_HISTORY), 184, top + 82, 136, 28, 1);
        MoveWindow(
            GetDlgItem(window, REQUEST_DELETE),
            328,
            top + 82,
            136,
            28,
            1,
        );
    }
}

fn position_history_actions(
    window: HWND,
    visible_rows: &[(usize, i32, i32)],
    (preview, restore, idle): (bool, bool, bool),
) {
    // SAFETY: The child buttons belong to the live history window.
    unsafe {
        let mut area = RECT::default();
        if GetClientRect(window, &mut area) == 0 {
            return;
        }
        let right = area.right - 28;
        let preview_x = right - if restore { 220 } else { 80 };
        let position = |id, x, y: Option<i32>, width| {
            let button = GetDlgItem(window, id);
            if let Some(y) = y {
                let mut bounds = RECT::default();
                GetWindowRect(button, &mut bounds);
                MapWindowPoints(null_mut(), window, (&raw mut bounds).cast(), 2);
                if bounds.left != x || bounds.top != y || bounds.right - bounds.left != width {
                    SetWindowPos(
                        button,
                        null_mut(),
                        x,
                        y,
                        width,
                        28,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                if (IsWindowEnabled(button) != 0) != idle {
                    EnableWindow(button, i32::from(idle));
                }
                if IsWindowVisible(button) == 0 {
                    ShowWindow(button, SW_SHOWNA);
                }
            } else if IsWindowVisible(button) != 0 {
                ShowWindow(button, SW_HIDE);
            }
        };
        position(PREVIEW_CURRENT, preview_x, preview.then_some(94), 80);
        for index in 0..document::HISTORY_PAGE_VERSIONS {
            let full_row = visible_rows.iter().find_map(|&(row, top, bottom)| {
                (row == index && bottom - top == HISTORY_ROW_HEIGHT).then_some(top)
            });
            for (first, allowed, x, width) in [
                (HISTORY_PREVIEW_FIRST, preview, preview_x, 80),
                (HISTORY_RESTORE_FIRST, restore, right - 132, 132),
            ] {
                let y = full_row
                    .filter(|_| allowed)
                    .map(|top| top + (HISTORY_ROW_HEIGHT - 28) / 2);
                position(first + index as i32, x, y, width);
            }
        }
    }
}

fn position_folder_controls(window: HWND) {
    let mut area = RECT::default();
    // SAFETY: All controls are owned by this window and positions are in client coordinates.
    unsafe {
        if GetClientRect(window, &mut area) == 0 {
            return;
        }
        let top = (area.bottom - FOOTER_HEIGHT + FOLDER_SELECTION_HEIGHT + 8).max(0);
        let right = area.right - 20;
        for (id, x, y, width, height) in [
            (FOLDER_KEY_STATUS, 193, 19, 116, 24),
            (OPEN_PARENT, 20, FOLDER_NAV_TOP, 64, FOLDER_NAV_HEIGHT),
            (
                FOLDER_IMPORT,
                right - 104,
                FOLDER_NAV_TOP,
                104,
                FOLDER_NAV_HEIGHT,
            ),
            (LOCK_FOLDER_FILE, right - 248, 16, 126, 28),
            (CLOSE_FOLDER, right - 112, 16, 112, 28),
            (APP_STATUS, 20, top + 34, (right - 20).max(1), 33),
            (APP_REQUIREMENTS, 20, top + 68, 194, 28),
            (CANCEL_FOLDER_OPEN, 20, top + 68, 156, 28),
            (FOLDER_SAVE_OPTIONS, 184, top + 68, 122, 28),
            (FOLDER_SESSION_DETAILS, 314, top + 68, 124, 28),
            (FOLDER_MANAGE, right - 218, top + 68, 118, 28),
            (REFRESH_FOLDER, right - 92, top + 68, 92, 28),
        ] {
            MoveWindow(GetDlgItem(window, id), x, y, width, height, 1);
        }
    }
}

fn show_folder_open_choice(window: HWND, choice: FolderOpenChoice<'_>, ready: bool) {
    let name;
    let caption = match choice {
        FolderOpenChoice::Subfolder => w!("Open subfolder"),
        FolderOpenChoice::Single { label, .. } => {
            name = format!("Open in {label}")
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>();
            name.as_ptr()
        }
        _ => w!("Open"),
    };
    // SAFETY: The controls are live and the window copies the terminated caption.
    unsafe {
        SetDlgItemTextW(window, OPEN_FILE, caption);
        SetDlgItemTextW(
            window,
            CLOSE_FOLDER,
            if choice.show_app_availability() {
                w!("Back to vault")
            } else {
                w!("Lock names")
            },
        );
        let split = GetDlgItem(window, OPEN_SPLIT);
        let has_menu = choice.has_open_menu();
        SetDlgItemTextW(window, OPEN_SPLIT, caption);
        ShowWindow(split, if has_menu { SW_SHOWNA } else { SW_HIDE });
        EnableWindow(split, i32::from(ready && has_menu));
        let open = GetDlgItem(window, OPEN_FILE);
        let enabled = matches!(
            choice,
            FolderOpenChoice::Subfolder | FolderOpenChoice::Single { .. }
        ) && !has_menu;
        ShowWindow(
            open,
            if enabled || matches!(choice, FolderOpenChoice::Unavailable) {
                SW_SHOWNA
            } else {
                SW_HIDE
            },
        );
        EnableWindow(open, i32::from(ready && enabled));
    }
}

fn position_folder_actions(
    window: HWND,
    choice: FolderOpenChoice<'_>,
    selected: Option<usize>,
    visible_rows: &[(usize, i32, i32)],
) {
    // SAFETY: The parent and its child buttons belong to the current UI thread.
    unsafe {
        let mut area = RECT::default();
        if GetClientRect(window, &mut area) == 0 {
            return;
        }
        let footer = (area.bottom - FOOTER_HEIGHT + FOLDER_SELECTION_HEIGHT + 8).max(0);
        let right = area.right - 20;
        let primary = if choice.has_open_menu() {
            OPEN_SPLIT
        } else {
            OPEN_FILE
        };
        let inline = visible_rows.iter().find_map(|&(index, top, bottom)| {
            (selected == Some(index) && bottom - top >= 28).then_some(top + (bottom - top - 28) / 2)
        });
        let open_width = match choice {
            FolderOpenChoice::Unavailable => 92,
            FolderOpenChoice::Single { .. } => FOLDER_NAMED_OPEN_WIDTH,
            FolderOpenChoice::Multiple => 104,
            _ => 168,
        };
        let availability = choice.show_app_availability();
        let bottom = footer + 68;
        for (id, x, y, width) in [
            (OPEN_SPLIT, right - open_width, footer, open_width),
            (EDIT_FILE, right - open_width - 216, footer, 208),
            (OPEN_FILE, right - open_width, footer, open_width),
            (
                CLOSE_FOLDER,
                if availability { 20 } else { right - 112 },
                if availability { bottom } else { 16 },
                112,
            ),
            (
                APP_REQUIREMENTS,
                if availability { right - 194 } else { 20 },
                bottom,
                194,
            ),
            (
                FOLDER_MANAGE,
                right - if availability { 322 } else { 218 },
                bottom,
                118,
            ),
            (
                FOLDER_SAVE_OPTIONS,
                if availability { 136 } else { 222 },
                bottom,
                110,
            ),
            (
                FOLDER_SESSION_DETAILS,
                if availability { 252 } else { 338 },
                bottom,
                112,
            ),
            (
                REFRESH_FOLDER,
                right - 92,
                if availability { 16 } else { bottom },
                92,
            ),
        ] {
            let (x, y) = inline
                .filter(|_| id == primary)
                .map_or((x, y), |y| (right - width - FOLDER_ACTION_INSET, y));
            let button = GetDlgItem(window, id);
            let mut rect = RECT::default();
            if GetWindowRect(button, &mut rect) == 0 {
                continue;
            }
            MapWindowPoints(null_mut(), window, (&raw mut rect).cast(), 2);
            if rect.left != x
                || rect.top != y
                || rect.right - rect.left != width
                || rect.bottom - rect.top != 28
            {
                MoveWindow(button, x, y, width, 28, 1);
            }
        }
    }
}

fn folder_status(window: HWND, message: &str) {
    let text: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: SetDlgItemTextW copies the terminated label from this buffer.
    unsafe {
        SetDlgItemTextW(window, APP_STATUS, text.as_ptr());
    }
}

fn draw_folder_split_notification(window: HWND, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    if wparam != OPEN_SPLIT as usize || lparam == 0 {
        return None;
    }
    // SAFETY: The caller is handling WM_NOTIFY with a structure valid for this message.
    unsafe {
        let event = &*(lparam as *const NMHDR);
        (event.code == NM_CUSTOMDRAW && event.hwndFrom == GetDlgItem(window, OPEN_SPLIT))
            .then(|| appearance::draw_split_button(&*(lparam as *const NMCUSTOMDRAW)))
    }
}

fn post_share_access_revoked(window: HWND, state: OpenState) {
    if matches!(
        state,
        OpenState::ShareAccessRevoked | OpenState::ShareAccessRevokedWithUnsavedChanges
    ) {
        // SAFETY: The modal dialog runs after the current folder state borrow ends.
        unsafe {
            PostMessageW(
                window,
                SHOW_SHARE_ACCESS_REVOKED,
                usize::from(state == OpenState::ShareAccessRevokedWithUnsavedChanges),
                0,
            )
        };
    }
}

fn post_integrity_failure(window: HWND, scope: WPARAM) {
    // SAFETY: The live window processes the dialog only after releasing its state borrow.
    unsafe { PostMessageW(window, SHOW_INTEGRITY_FAILURE, scope, 0) };
}

// SAFETY: Win32 delivers messages on the UI thread with a live window. Window
// user data is the borrowed state from run and is cleared during destruction.
unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match message {
            WM_NOTIFY => {
                if let Some(result) = draw_folder_split_notification(window, wparam, lparam) {
                    return result;
                }
            }
            WM_NCCREATE => {
                let create = &*(lparam as *const CREATESTRUCTW);
                SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
                return 1;
            }
            WM_NCDESTROY => {
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
                appearance::release();
            }
            WM_DESTROY => {
                KillTimer(window, CHECK_TIMER);
                PostQuitMessage(0);
                return 0;
            }
            WM_COPY | WM_PASTE | WM_CUT | WM_PRINT | WM_PRINTCLIENT | WM_GETOBJECT => return 0,
            WM_DRAWITEM if wparam == appearance::REVOCATION_NOTICE as usize => {
                return appearance::draw_revocation(lparam);
            }
            WM_DRAWITEM
                if matches!(
                    wparam as i32,
                    OPEN_FILE | EDIT_FILE | APP_REQUIREMENTS | FOLDER_MANAGE
                ) =>
            {
                return appearance::draw_button(lparam);
            }
            WM_DRAWITEM
                if (HISTORY_RESTORE_FIRST as usize..HISTORY_ACTION_END as usize)
                    .contains(&wparam) =>
            {
                return appearance::draw_button(lparam);
            }
            WM_TIMER if wparam == appearance::REVOCATION_TIMER => {
                appearance::update_revocation(window, None);
                return 0;
            }
            _ => {}
        }
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *const RefCell<LocationWindow>;
        if let Some(state_cell) = state.as_ref()
            && let Ok(mut state) = state_cell.try_borrow_mut()
        {
            match message {
                WM_SIZE => {
                    if state.is_folder() {
                        position_folder_controls(window)
                    } else {
                        position_file_controls(window, state.history.is_some())
                    }
                    appearance::position_revocation(window);
                    InvalidateRect(window, null(), 1);
                    return 0;
                }
                WM_CTLCOLORSTATIC if state.is_folder() => {
                    let control = GetDlgCtrlID(lparam as HWND);
                    return if control == FOLDER_KEY_STATUS {
                        appearance::highlight_control_color(wparam)
                    } else if control == APP_STATUS && state.no_approved_app() {
                        appearance::warning_control_color(wparam)
                    } else {
                        appearance::control_color(wparam)
                    };
                }
                WM_GETMINMAXINFO => {
                    let info = &mut *(lparam as *mut MINMAXINFO);
                    info.ptMinTrackSize.x = if state.is_folder() { 600 } else { 490 };
                    info.ptMinTrackSize.y = if state.is_folder() { 380 } else { 340 };
                    return 0;
                }
                WM_GETDLGCODE if state.is_folder() || state.history.is_some() => {
                    let flags = if state.is_folder() && wparam as u16 == VK_RETURN {
                        DLGC_WANTARROWS | DLGC_WANTMESSAGE
                    } else {
                        DLGC_WANTARROWS
                    };
                    return flags as LRESULT;
                }
                SHOW_SHARE_ACCESS_REVOKED => {
                    drop(state);
                    super::dialogs::show_share_access_revoked(window, wparam != 0);
                    return 0;
                }
                SHOW_INTEGRITY_FAILURE => {
                    let failure = match wparam {
                        RETAINED_INTEGRITY_FAILURE => IntegrityFailure::RetainedVersion,
                        FOLDER_FILE_INTEGRITY_FAILURE => IntegrityFailure::FolderFile,
                        FOLDER_INTEGRITY_FAILURE => IntegrityFailure::Folder,
                        _ => return 0,
                    };
                    drop(state);
                    show_integrity_failure(window, failure);
                    return 0;
                }
                CHANGE_FOLDER_APP => {
                    let change = state.change_app.take();
                    drop(state);
                    if let Some((row, mode)) = change {
                        choose_folder_app_for(window, state_cell, (row, Some(mode)));
                    }
                    return 0;
                }
                WM_NOTIFY if state.is_folder() && wparam == OPEN_SPLIT as usize && lparam != 0 => {
                    let event = &*(lparam as *const NMHDR);
                    if event.code == BCN_DROPDOWN
                        && event.hwndFrom == GetDlgItem(window, OPEN_SPLIT)
                    {
                        drop(state);
                        select_folder_open_action(window, state_cell, event.hwndFrom);
                    }
                    return 0;
                }
                WM_COMMAND if state.is_folder() => {
                    match (wparam as u16 as i32, (wparam >> 16) as u16) {
                        (OPEN_FILE | OPEN_SPLIT, 0) => {
                            drop(state);
                            open_folder_selection(window, state_cell);
                        }
                        (EDIT_FILE, 0) => {
                            drop(state);
                            request_folder_edit(window, state_cell);
                        }
                        (REFRESH_FOLDER, 0) => state.refresh_folder(window),
                        (OPEN_PARENT, 0) => state.open_parent(window),
                        (FOLDER_IMPORT, 0) => {
                            if let Some(row) = state.selected_row()
                                && state.hand_off_folder_row(
                                    window,
                                    row,
                                    folder::selection::Handoff::Import,
                                )
                            {
                                drop(state);
                                DestroyWindow(window);
                            }
                        }
                        (CANCEL_FOLDER_OPEN, 0) => state.cancel_folder_open(window),
                        (FOLDER_MANAGE, 0) => {
                            if state.folder_files.is_empty()
                                && let Some(row) = state.selected_row()
                                && state.hand_off_folder_row(
                                    window,
                                    row,
                                    folder::selection::Handoff::ManageVault,
                                )
                            {
                                drop(state);
                                DestroyWindow(window);
                            }
                        }
                        (LOCK_FOLDER_FILE, 0) => state.lock_folder_file(window),
                        (FOLDER_SAVE_OPTIONS, 0) => {
                            drop(state);
                            show_folder_save_options(window, state_cell);
                        }
                        (FOLDER_SESSION_DETAILS, 0) => {
                            drop(state);
                            show_folder_session(window, state_cell);
                        }
                        (APP_REQUIREMENTS, 0) if state.selected_row().is_some() => {
                            use super::dialogs::{AppRequirementsAction, AppRequirementsContext};
                            let row = state.selected_row();
                            let context = if state.apps_confirmed && state.folder_open.is_none() {
                                AppRequirementsContext::ProtectedFolder
                            } else {
                                AppRequirementsContext::ReadOnly
                            };
                            let available =
                                (state.apps_confirmed || !state.apps.is_empty()).then(|| {
                                    profiles::Page {
                                        entries: state
                                            .apps
                                            .iter()
                                            .take(profiles::PAGE_LIMIT)
                                            .cloned()
                                            .collect(),
                                        more: !state.apps_confirmed
                                            || state.apps.len() > profiles::PAGE_LIMIT,
                                    }
                                });
                            // The modal loop must keep processing the session timer.
                            drop(state);
                            let choice = super::dialogs::show_app_requirements(
                                window,
                                available.as_ref(),
                                context,
                            );
                            if choice == AppRequirementsAction::Draft
                                && GetWindowLongPtrW(window, GWLP_USERDATA)
                                    == std::ptr::from_ref(state_cell) as isize
                                && let Some(row) = row
                                && state_cell.borrow_mut().hand_off_folder_row(
                                    window,
                                    row,
                                    folder::selection::Handoff::AppReview,
                                )
                            {
                                DestroyWindow(window);
                            }
                        }
                        (CLOSE_FOLDER, 0) => {
                            state.lock_folder_view(window);
                            drop(state);
                            DestroyWindow(window);
                        }
                        _ => {}
                    }
                    return 0;
                }
                WM_CLOSE if state.is_folder() => {
                    state.lock_folder_view(window);
                    drop(state);
                    DestroyWindow(window);
                    return 0;
                }
                WM_COMMAND => {
                    match (wparam as u16 as i32, (wparam >> 16) as u16) {
                        (REVIEW_STORAGE, 0) => {
                            let usage = state.storage_usage();
                            // Let the modal loop continue consuming the session timer.
                            drop(state);
                            match usage {
                                Ok(usage) => show_storage_usage(window, usage),
                                Err(reason) => folder_status(window, reason),
                            }
                        }
                        (REVIEW_RETENTION, 0) => {
                            let history = state.history_maintenance();
                            drop(state);
                            match history {
                                Ok(history) => {
                                    review_history_maintenance(window, state_cell, history)
                                }
                                Err(reason) => folder_status(window, reason),
                            }
                        }
                        (OPEN_HISTORY, 0) => state.open_history(window, false),
                        (APP_POLICY, 0) => {
                            drop(state);
                            review_file_apps(window, state_cell);
                        }
                        (EXPORT_COPY, 0) => {
                            drop(state);
                            request_file_export(window, state_cell);
                        }
                        (NEXT_HISTORY, 0) => state.open_history(window, true),
                        (PREVIEW_VERSION, 0) => state.check_history_preview(window, true),
                        (PREVIEW_CURRENT, 0) => {
                            let (preview, _, idle) = state.history_actions();
                            if preview && idle {
                                drop(state);
                                request_history_preview(window, state_cell, None);
                            }
                        }
                        (id, 0) if (HISTORY_PREVIEW_FIRST..HISTORY_ACTION_END).contains(&id) => {
                            let (preview, restore, idle) = state.history_actions();
                            let (allowed, index) = if id < HISTORY_RESTORE_FIRST {
                                (preview, (id - HISTORY_PREVIEW_FIRST) as usize)
                            } else {
                                (restore, (id - HISTORY_RESTORE_FIRST) as usize)
                            };
                            if idle
                                && allowed
                                && state.visible_rows.iter().any(|&(row, _, _)| row == index)
                            {
                                state.select_history_row(window, index);
                                if id < HISTORY_RESTORE_FIRST {
                                    drop(state);
                                    request_history_preview(window, state_cell, Some(index));
                                } else {
                                    state.request_restore(window);
                                }
                            }
                        }
                        (REQUEST_DELETE, 0) => state.request_delete(window),
                        _ => {}
                    }
                    return 0;
                }
                WM_LBUTTONDOWN | WM_LBUTTONDBLCLK
                    if state.is_folder() || state.history.is_some() =>
                {
                    let y = (lparam >> 16) as i16 as i32;
                    if let Some((index, _, _)) = state
                        .visible_rows
                        .iter()
                        .copied()
                        .find(|(_, top, bottom)| y >= *top && y < *bottom)
                    {
                        if message == WM_LBUTTONDOWN {
                            SetFocus(window);
                            if state.is_folder() {
                                state.select_row(window, index);
                            } else {
                                state.select_history_row(window, index);
                            }
                        } else if state.is_folder() && state.selected == Some(index) {
                            drop(state);
                            open_folder_selection(window, state_cell);
                        }
                    }
                    return 0;
                }
                WM_TIMER if wparam == CHECK_TIMER => {
                    let session = state.session;
                    if session_active(
                        &mut state.client,
                        session,
                        Instant::now() + Duration::from_secs(1),
                    ) != Ok(true)
                    {
                        state.details.take();
                        state.history.take();
                        drop(state);
                        EndMenu();
                        DestroyWindow(window);
                    } else if state.retention_pending.is_some() {
                        state.check_retention_change(window);
                    } else if state.export_pending.is_some() {
                        state.check_export(window);
                    } else if state.file_action_pending.is_some() {
                        state.check_file_action(window);
                    } else if state.preview.is_some() {
                        state.check_history_preview(window, false);
                    } else if state.folder_open.is_some() {
                        state.poll_folder_open(window, false);
                    } else if state.app_discovery.is_some() {
                        if state.poll_app_discovery(window) {
                            drop(state);
                            open_folder_selection(window, state_cell);
                        }
                    } else if !state.folder_files.is_empty() {
                        state.poll_folder_file(window);
                    }
                    return 0;
                }
                WM_KEYDOWN if state.is_folder() && wparam as u16 == VK_RETURN => {
                    if lparam & (1 << 30) == 0 {
                        drop(state);
                        open_folder_selection(window, state_cell);
                    }
                    return 0;
                }
                WM_KEYDOWN => {
                    if (state.is_folder() || state.history.is_some())
                        && matches!(wparam as u16, VK_UP | VK_DOWN)
                    {
                        let count = if let Some(history) = &state.history {
                            history.rows.len()
                        } else {
                            state
                                .details
                                .as_ref()
                                .map_or(0, |details| details.rows.len())
                        };
                        if count != 0 {
                            let new_index = match (state.selected, wparam as u16) {
                                (Some(index), VK_UP) => index.saturating_sub(1),
                                (Some(index), _) => (index + 1).min(count - 1),
                                (None, _) => 0,
                            };
                            if state.is_folder() {
                                state.select_row(window, new_index);
                            } else {
                                state.select_history_row(window, new_index);
                            }
                        }
                        return 0;
                    }
                    let delta = match wparam as u16 {
                        VK_UP => -24,
                        VK_DOWN => 24,
                        VK_PRIOR => -240,
                        VK_NEXT => 240,
                        _ => 0,
                    };
                    if delta != 0 {
                        state.scroll = state.scroll.saturating_add(delta).max(0);
                        InvalidateRect(window, null(), 1);
                    }
                }
                WM_MOUSEWHEEL => {
                    let delta = ((wparam >> 16) as i16 as i32) / 4;
                    state.scroll = state.scroll.saturating_sub(delta).max(0);
                    InvalidateRect(window, null(), 1);
                    return 0;
                }
                WM_PAINT => {
                    let mut paint = PAINTSTRUCT::default();
                    let dc = BeginPaint(window, &mut paint);
                    if !dc.is_null() {
                        if state.is_folder() {
                            SelectObject(dc, appearance::font(false, false));
                        }
                        paint_details(window, dc, &mut state);
                        if state.is_folder()
                            && let Some(name) = state.selected_file_name()
                        {
                            paint_folder_selection(window, dc, name);
                        }
                    }
                    EndPaint(window, &paint);
                    if state.is_folder() {
                        position_folder_actions(
                            window,
                            state.folder_open_choice(),
                            state.selected,
                            &state.visible_rows,
                        );
                    } else {
                        position_history_actions(
                            window,
                            &state.visible_rows,
                            state.history_actions(),
                        );
                    }
                    return 0;
                }
                _ => {}
            }
        }
        DefWindowProcW(window, message, wparam, lparam)
    }
}

fn history_maintenance_status(
    kind: HistoryAction,
    state: document::retention::State,
) -> &'static str {
    use document::retention::State;
    match (kind, state) {
        (_, State::Busy) => "Folder history is busy. Close open files from this folder and retry.",
        (HistoryAction::ChangeRetention, State::Pending) => {
            "Retention change pending. Follow the hardware prompt."
        }
        (HistoryAction::ChangeRetention, State::Committed) => "The folder retention rule changed.",
        (HistoryAction::ChangeRetention, State::Declined) => {
            "Retention change approval was declined."
        }
        (HistoryAction::ChangeRetention, State::StaleReview) => {
            "The retention rule changed. Review the current rule and retry."
        }
        (HistoryAction::ChangeRetention, State::Unconfirmed) => {
            "The retention change is unconfirmed. Review the current rule before retrying."
        }
        (HistoryAction::ChangeRetention, State::Failed) => {
            "The service could not complete the retention change."
        }
        (HistoryAction::Purge, State::Pending) => {
            "History purge pending. Follow the hardware prompt."
        }
        (HistoryAction::Purge, State::Committed) => "The selected folder revisions were purged.",
        (HistoryAction::Purge, State::Declined) => "History purge approval was declined.",
        (HistoryAction::Purge, State::StaleReview) => {
            "The folder history or rule changed. Review the current range before retrying."
        }
        (HistoryAction::Purge, State::Unconfirmed) => {
            "The history purge outcome is unconfirmed. Review the current range before retrying."
        }
        (HistoryAction::Purge, State::Failed) => {
            "The service could not complete the history purge."
        }
        (HistoryAction::RestoreCollection, State::Pending) => {
            "Folder restore pending. Follow the hardware prompt."
        }
        (HistoryAction::RestoreCollection, State::Committed) => {
            "The folder was restored as a new revision."
        }
        (HistoryAction::RestoreCollection, State::Declined) => {
            "Folder restore approval was declined."
        }
        (HistoryAction::RestoreCollection, State::StaleReview) => {
            "The folder history changed. Review the current range before retrying."
        }
        (HistoryAction::RestoreCollection, State::Unconfirmed) => {
            "The folder restore outcome is unconfirmed. Review the current revision before retrying."
        }
        (HistoryAction::RestoreCollection, State::Failed) => {
            "The service could not complete the folder restore."
        }
    }
}

fn review_history_maintenance(
    window: HWND,
    cell: &RefCell<LocationWindow>,
    history: document::HistoryMaintenance,
) {
    use super::dialogs::HistoryMaintenanceAction;
    use document::retention::Action;
    let owner = std::ptr::from_ref(cell);
    let choice = super::dialogs::show_history_maintenance(window, history, purge_range(history));
    // SAFETY: The metadata timer may close the owner during the dialog.
    let live_owner = || unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } == owner as isize;
    if !live_owner() {
        return;
    }
    if choice == Ok(HistoryMaintenanceAction::VersionHistory) {
        if let Ok(mut state) = cell.try_borrow_mut() {
            state.open_history(window, false);
        }
        return;
    }
    let answer = (|| match choice? {
        HistoryMaintenanceAction::Change => {
            let Some(value) = super::dialogs::enter_retention_minimum(window)? else {
                return Ok(None);
            };
            let minimum = std::num::NonZeroU64::new(value);
            if minimum == history.minimum_revisions {
                return Err("Choose a different retention rule.");
            }
            Ok(Some(Action::Start {
                expected_revision: history.rule_revision,
                minimum,
            }))
        }
        HistoryMaintenanceAction::Purge => review_purge_boundary(window, history),
        HistoryMaintenanceAction::RestoreCollection => {
            let last = history
                .current
                .checked_sub(1)
                .filter(|&revision| revision >= history.oldest)
                .ok_or("There is no earlier retained folder revision.")?;
            let retained =
                super::dialogs::enter_collection_restore_revision(window, history.oldest, last)?;
            Ok(retained.map(|retained| Action::StartRestore {
                current: history.current,
                retained,
            }))
        }
        _ => Ok(None),
    })();
    // SAFETY: The modal dialogs can process session expiry and close the owner.
    let current =
        unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *const RefCell<LocationWindow>;
    if current != owner {
        return;
    }
    // SAFETY: The original window still owns this state.
    if let Some(cell) = unsafe { current.as_ref() } {
        match answer {
            Ok(Some(action)) => {
                if let Ok(mut state) = cell.try_borrow_mut() {
                    state.start_history_maintenance(window, action);
                }
            }
            Ok(None) => {}
            Err(reason) => folder_status(window, reason),
        }
    }
}

fn purge_range(history: document::HistoryMaintenance) -> Option<(u64, u64)> {
    if !history.permissions.purge_history {
        return None;
    }
    let first = history.oldest.checked_add(1)?;
    let minimum = history.minimum_revisions?.get();
    let last = history.current.checked_sub(minimum - 1)?;
    (first <= last).then_some((first, last))
}

fn review_purge_boundary(
    window: HWND,
    history: document::HistoryMaintenance,
) -> Result<Option<document::retention::Action>, &'static str> {
    const CONTINUE: i32 = 1339;
    let (first, last) = purge_range(history).ok_or("The current rule does not permit a purge.")?;
    let Some(retain_from) = super::dialogs::enter_purge_boundary(window, first, last)? else {
        return Ok(None);
    };
    let content = format!(
        "Purge collection revisions {} through {}. Keep revisions {retain_from} through {}.

This affects the whole collection and permanently removes the selected revisions from live vault history.",
        history.oldest,
        retain_from - 1,
        history.current,
    );
    if super::dialogs::task_dialog(
        window,
        w!("Mexasafe · Request history purge?"),
        w!("Request history purge?"),
        &content,
        &[super::dialogs::task_button(
            CONTINUE,
            w!("Continue to hardware approval"),
        )],
        false,
    )? != CONTINUE
    {
        return Ok(None);
    }
    Ok(Some(document::retention::Action::StartPurge {
        expected_revision: history.rule_revision,
        oldest: history.oldest,
        current: history.current,
        retain_from,
    }))
}

fn show_storage_usage(window: HWND, usage: document::StorageUsage) {
    let content = format!(
        "Encrypted file versions  {} / {} bytes\nDirectory manifests  {} / {} bytes\nCommit history  {} / {} bytes\n\nThese are the quota limits for this folder.",
        usage.objects.used,
        usage.objects.limit,
        usage.manifests.used,
        usage.manifests.limit,
        usage.commits.used,
        usage.commits.limit,
    );
    let _ = super::dialogs::task_dialog(
        window,
        w!("Mexasafe · Vault storage"),
        w!("Vault storage"),
        &content,
        &[],
        true,
    );
}

// SAFETY: When text is nonempty, dc must be live for this paint operation.
unsafe fn draw_paint_text(dc: HDC, text: &[u16], area: &mut RECT, flags: u32) -> i32 {
    if text.is_empty() {
        return 0;
    }
    // SAFETY: The text and rectangle outlive the call, and the caller supplies the DC.
    unsafe { DrawTextW(dc, text.as_ptr(), text.len() as i32, area, flags) }
}

fn paint_folder_selection(window: HWND, dc: HDC, name: &[u16]) {
    let mut area = RECT::default();
    // SAFETY: The call uses the live restricted window, its paint context,
    // and the authenticated filename already held in the active window state.
    unsafe {
        if GetClientRect(window, &mut area) == 0 {
            return;
        }
        area.left = 20;
        area.right -= 20;
        area.top = (area.bottom - FOOTER_HEIGHT + 4).max(0);
        area.bottom = area.top + FOLDER_SELECTION_HEIGHT;
        let background = SetBkMode(dc, TRANSPARENT as i32);
        draw_paint_text(
            dc,
            name,
            &mut area,
            DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );
        SetBkMode(dc, background);
    }
}

fn paint_details(window: HWND, dc: HDC, state: &mut LocationWindow) {
    state.visible_rows.clear();
    let Some(details) = &state.details else {
        return;
    };
    let mut bounds = RECT::default();
    // SAFETY: The window and device context are live for this paint message.
    if unsafe { GetClientRect(window, &mut bounds) } == 0 || bounds.right < 180 {
        return;
    }
    let folder = details.version.is_none();
    bounds.bottom = (bounds.bottom
        - if folder {
            FOOTER_HEIGHT
        } else if state.history.is_some() {
            HISTORY_FOOTER_HEIGHT
        } else {
            FILE_FOOTER_HEIGHT
        })
    .max(0);
    if let Some(history) = state.history.as_ref() {
        let file = details
            .rows
            .first()
            .map_or(details.folder.as_slice(), |row| row.name.as_slice());
        let height = (bounds.bottom - HISTORY_ROWS_TOP).max(0);
        if state.scroll_to_selection {
            if let Some(index) = state.selected {
                let top = index as i32 * HISTORY_ROW_HEIGHT;
                let end = top + HISTORY_ROW_HEIGHT;
                state.scroll = state.scroll.min(top).max((end - height).min(top));
            }
            state.scroll_to_selection = false;
        }
        state.scroll = state
            .scroll
            .min((history.rows.len() as i32 * HISTORY_ROW_HEIGHT - height).max(0));
        paint_history(
            dc,
            bounds,
            file,
            history,
            state.removed_mode,
            state.scroll,
            state.selected,
            &mut state.visible_rows,
        );
        return;
    }
    paint_file_listing(
        dc,
        bounds,
        details,
        state.removed_mode,
        state.selected,
        &mut state.scroll,
        &mut state.scroll_to_selection,
        &mut state.visible_rows,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "native paint inputs and separate layout outputs"
)]
fn paint_file_listing(
    dc: HDC,
    bounds: RECT,
    details: &FileDetails,
    removed_mode: bool,
    selected: Option<usize>,
    scroll: &mut i32,
    scroll_to_selection: &mut bool,
    visible_rows: &mut Vec<(usize, i32, i32)>,
) {
    let folder = details.version.is_none();
    let rows = &details.rows;
    let path = &details.folder;
    let right = bounds.right - 20;
    let columns_right = right
        - if folder {
            FOLDER_NAMED_OPEN_WIDTH + FOLDER_ACTION_INSET + 6
        } else {
            0
        };
    let modified_column = columns_right - 154;
    let size_column = if folder {
        modified_column - 82
    } else {
        (columns_right - 96).max(90)
    };
    let size_right = if folder {
        modified_column - 10
    } else {
        columns_right
    };
    let name_start = if folder { 47 } else { 20 };
    let flags = DT_NOPREFIX | DT_WORDBREAK;
    let measure = |text: &[u16], left, right| {
        let mut area = RECT {
            left,
            right,
            ..bounds
        };
        // SAFETY: The context and text remain live through this synchronous layout call.
        unsafe { draw_paint_text(dc, text, &mut area, flags | DT_CALCRECT) }
    };
    let draw = |text: &[u16], left, top, right| {
        let mut area = RECT {
            left,
            top,
            right,
            ..bounds
        };
        // SAFETY: The context and text remain live through this synchronous draw call.
        unsafe { draw_paint_text(dc, text, &mut area, flags) };
    };
    let draw_label = |text: &str, left, top, right| {
        let wide: Vec<_> = text.encode_utf16().collect();
        draw(&wide, left, top, right);
    };
    let folder_height = if folder { 0 } else { measure(path, 20, right) };
    let row_heights: Vec<_> = rows
        .iter()
        .map(|row| {
            let name_height = if folder {
                // SAFETY: Measure with the emphasis font so selection never changes the row height.
                unsafe {
                    let old = SelectObject(dc, appearance::emphasis_font());
                    let height = measure(&row.name, name_start, size_column - 12);
                    SelectObject(dc, old);
                    height
                }
            } else {
                measure(&row.name, name_start, size_column - 12)
            };
            name_height
                .max(measure(&row.size, size_column, size_right))
                .max(if folder {
                    measure(&row.version_date, modified_column, columns_right)
                } else {
                    0
                })
                .max(if folder { 25 } else { 18 })
                + if folder { 10 } else { 4 }
        })
        .collect();
    let row_content_height = row_heights.iter().sum::<i32>();
    let scroll_origin = if folder { FOLDER_ROWS_TOP } else { 0 };
    let visible_height = (bounds.bottom - scroll_origin).max(0);
    let content_height = if folder {
        row_content_height
    } else {
        114 + folder_height + row_content_height
    };
    if *scroll_to_selection {
        if let Some(index) = selected.filter(|&index| index < row_heights.len()) {
            let preceding = row_heights[..index].iter().sum::<i32>();
            let position = if folder {
                preceding
            } else {
                82 + folder_height + preceding
            };
            let end = position + row_heights[index];
            if position < *scroll {
                *scroll = position;
            } else if end > scroll.saturating_add(visible_height) {
                *scroll = (end - visible_height).min(position);
            }
        }
        *scroll_to_selection = false;
    }
    *scroll = (*scroll).min((content_height - visible_height).max(0));
    let top = if folder { 10 } else { 20 - *scroll };
    let heading_font = if folder {
        // SAFETY: This DC is live and the previous font is restored immediately below.
        unsafe { SelectObject(dc, appearance::font(true, false)) }
    } else {
        null_mut()
    };
    draw_label(
        if removed_mode {
            "Deleted file history"
        } else if details.version.is_some() {
            "Protected file details"
        } else {
            "Local vault"
        },
        20,
        top,
        right,
    );
    if folder {
        // SAFETY: Restore the previous font before drawing the file list.
        if !heading_font.is_null() {
            unsafe { SelectObject(dc, heading_font) };
        }
        let frame = RECT {
            left: 92,
            right: right - 112,
            top: FOLDER_NAV_TOP,
            bottom: FOLDER_NAV_TOP + FOLDER_NAV_HEIGHT,
        };
        let mut text = RECT {
            left: frame.left + 10,
            right: frame.right - 10,
            ..frame
        };
        // SAFETY: The context is live and the path is bounded, session-scoped UTF-16.
        unsafe {
            FrameRect(dc, &frame, GetSysColorBrush(COLOR_3DSHADOW));
            let old_background = SetBkMode(dc, TRANSPARENT as i32);
            draw_paint_text(
                dc,
                path,
                &mut text,
                DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX | DT_VCENTER,
            );
            SetBkMode(dc, old_background);
        }
        if rows.is_empty() {
            draw_label(
                "No files or subfolders are available in this view.",
                20,
                FOLDER_HEADINGS_TOP,
                right,
            );
            return;
        }
    } else {
        if removed_mode {
            return;
        }
        draw(path, 20, top + 27, right);
    }
    let metadata_top = if folder {
        FOLDER_HEADINGS_TOP
    } else {
        top + 43 + folder_height
    };
    let headings = metadata_top;
    draw_label("Name", name_start, headings, size_column - 12);
    draw_label("Size", size_column, headings, size_right);
    if folder {
        draw_label("Modified", modified_column, headings, columns_right);
    }
    let saved_dc = if folder {
        if visible_height == 0 {
            return;
        }
        appearance::paint_list_rule(dc, 16, right, FOLDER_ROWS_TOP - 1);
        // SAFETY: Save the live paint context before restricting draws to the scrolling list.
        let saved = unsafe { SaveDC(dc) };
        if saved == 0 {
            return;
        }
        // SAFETY: The rectangle is within the current client area.
        unsafe { IntersectClipRect(dc, 0, FOLDER_ROWS_TOP, bounds.right, bounds.bottom) };
        saved
    } else {
        0
    };
    let mut y = if folder {
        FOLDER_ROWS_TOP - *scroll
    } else {
        headings + 19
    };
    for (index, (row, height)) in rows.iter().zip(row_heights).enumerate() {
        if y >= bounds.bottom {
            break;
        }
        if y + height > scroll_origin {
            if folder {
                visible_rows.push((index, y.max(scroll_origin), (y + height).min(bounds.bottom)));
            }
            let draw_row = || {
                let text_y = if folder { y + 7 } else { y };
                if folder && selected == Some(index) {
                    // SAFETY: The selected file name is drawn synchronously into the live DC.
                    unsafe {
                        let old = SelectObject(dc, appearance::emphasis_font());
                        draw(&row.name, name_start, text_y, size_column - 12);
                        SelectObject(dc, old);
                    }
                } else {
                    draw(&row.name, name_start, text_y, size_column - 12);
                }
                if folder {
                    if row.child.is_some() {
                        draw_label("Folder", size_column, text_y, size_right);
                    } else {
                        // SAFETY: The row is within the live paint context.
                        appearance::paint_file_icon(dc, 24, text_y, unsafe { GetTextColor(dc) });
                        draw(&row.version_date, modified_column, text_y, columns_right);
                    }
                }
                draw(&row.size, size_column, text_y, size_right);
            };
            if selected == Some(index) {
                let area = RECT {
                    left: 16,
                    top: y.max(scroll_origin),
                    right,
                    bottom: (y + height).min(bounds.bottom),
                };
                // SAFETY: The device context is live for this paint and the brush is system-owned.
                unsafe {
                    let old_color = if folder {
                        let (background, ink) = appearance::selection_colors();
                        let old_brush = SetDCBrushColor(dc, background);
                        FillRect(dc, &area, GetStockObject(DC_BRUSH));
                        SetDCBrushColor(dc, old_brush);
                        SetTextColor(dc, ink)
                    } else {
                        FillRect(dc, &area, GetSysColorBrush(COLOR_HIGHLIGHT));
                        SetTextColor(dc, GetSysColor(COLOR_HIGHLIGHTTEXT))
                    };
                    let old_background = SetBkMode(dc, TRANSPARENT as i32);
                    draw_row();
                    SetBkMode(dc, old_background);
                    SetTextColor(dc, old_color);
                }
            } else {
                draw_row();
            }
            if folder {
                appearance::paint_list_rule(dc, 16, right, y + height - 1);
            }
        }
        y += height;
    }
    if saved_dc != 0 {
        // SAFETY: This restores the state saved for the folder list above.
        unsafe { RestoreDC(dc, saved_dc) };
        appearance::paint_list_outline(
            dc,
            &RECT {
                left: 16,
                top: headings - 5,
                right,
                bottom: FOLDER_ROWS_TOP + row_content_height.min(visible_height),
            },
        );
    }
    if let Some(version) = &details.version {
        draw_label("Version", 20, y + 12, 76);
        draw(version, 76, y + 12, right);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "native paint inputs and separate layout outputs"
)]
fn paint_history(
    dc: HDC,
    bounds: RECT,
    file: &[u16],
    history: &HistoryView,
    removed: bool,
    scroll: i32,
    selected: Option<usize>,
    visible_rows: &mut Vec<(usize, i32, i32)>,
) {
    let left = 20;
    let right = bounds.right - 20;
    // SAFETY: The caller supplies a live paint DC and all text buffers outlive each draw call.
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        SetBkMode(dc, TRANSPARENT as i32);
        let draw = |text: &[u16], x, y, right, height| {
            let mut area = RECT {
                left: x,
                top: y,
                right,
                bottom: y + height,
            };
            draw_paint_text(
                dc,
                text,
                &mut area,
                DT_NOPREFIX | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        };
        let label = |text: &str, x, y, right, height| {
            let wide: Vec<_> = text.encode_utf16().collect();
            draw(&wide, x, y, right, height);
        };
        let version_row = |status, date: &[u16], id: &[u16], top, end, current| {
            let date_left = left + 8;
            let inline = end >= date_left + 288;
            let (badge_left, date_y, id_y) = if inline {
                (date_left + 172, top + 5, top + 30)
            } else {
                (date_left, top + 20, top + 38)
            };
            let badge_right = (badge_left + 115).min(end);
            let (background, ink) = if current {
                appearance::selection_colors()
            } else {
                (GetSysColor(COLOR_BTNFACE), GetSysColor(COLOR_BTNTEXT))
            };
            let old_brush = SetDCBrushColor(dc, background);
            FillRect(
                dc,
                &RECT {
                    left: badge_left,
                    top: top + 2,
                    right: badge_right,
                    bottom: top + 20,
                },
                GetStockObject(DC_BRUSH),
            );
            SetDCBrushColor(dc, old_brush);
            let previous = SetTextColor(dc, ink);
            label(status, badge_left + 4, top + 2, badge_right, 18);
            SetTextColor(dc, previous);
            let date_right = if inline { badge_left - 8 } else { end };
            draw(date, date_left, date_y, date_right, 18);
            draw(id, date_left, id_y, end, 18);
        };
        SelectObject(dc, appearance::font(true, false));
        label(
            if removed {
                "Deleted file history"
            } else {
                "Version history"
            },
            left,
            10,
            right,
            38,
        );
        SelectObject(dc, appearance::font(false, true));
        draw(file, left, 48, right, 25);
        SelectObject(dc, appearance::font(false, false));
        if history.base.is_some() {
            appearance::paint_list_rule(dc, left, right, 78);
            let version_right = right
                - if removed {
                    8
                } else if history.can_restore {
                    230
                } else {
                    90
                };
            version_row(
                if removed {
                    "Last removed"
                } else {
                    "Current version"
                },
                &history.base_date,
                &history.base_label,
                80,
                version_right,
                true,
            );
        }
        if bounds.bottom > HISTORY_ROWS_TOP {
            IntersectClipRect(dc, left, HISTORY_ROWS_TOP, right, bounds.bottom);
            appearance::paint_list_rule(dc, left, right, HISTORY_ROWS_TOP);
            let actions_left = right
                - if history.can_restore && !removed {
                    230
                } else {
                    142
                };
            for (index, row) in history.rows.iter().enumerate() {
                let y = HISTORY_ROWS_TOP + index as i32 * HISTORY_ROW_HEIGHT - scroll;
                let end = y + HISTORY_ROW_HEIGHT;
                if y >= bounds.bottom {
                    break;
                }
                if end <= HISTORY_ROWS_TOP {
                    continue;
                }
                visible_rows.push((index, y.max(HISTORY_ROWS_TOP), end.min(bounds.bottom)));
                let previous = if selected == Some(index) {
                    let (background, ink) = appearance::selection_colors();
                    let brush_color = SetDCBrushColor(dc, background);
                    FillRect(
                        dc,
                        &RECT {
                            left,
                            top: y,
                            right,
                            bottom: end,
                        },
                        GetStockObject(DC_BRUSH),
                    );
                    SetDCBrushColor(dc, brush_color);
                    SetTextColor(dc, ink)
                } else {
                    GetTextColor(dc)
                };
                version_row(
                    "Earlier version",
                    &row.version_date,
                    &row.name,
                    y,
                    actions_left,
                    false,
                );
                SetTextColor(dc, previous);
                appearance::paint_list_rule(dc, left, right, end - 1);
            }
        }
        RestoreDC(dc, saved);
    }
}

#[cfg(test)]
mod open_menu_tests {
    use super::*;

    const MAIN_OPEN: usize = 3;

    #[test]
    fn absent_folder_metadata_has_zero_paint_height() {
        use windows_sys::Win32::Graphics::Gdi::{CreateCompatibleDC, DeleteDC};

        let mut bounds = RECT {
            left: 0,
            top: 0,
            right: 200,
            bottom: 100,
        };
        // SAFETY: The test owns the memory DC and releases it after the measurement.
        unsafe {
            let dc = CreateCompatibleDC(null_mut());
            assert!(!dc.is_null());
            let height = draw_paint_text(dc, &[], &mut bounds, DT_WORDBREAK | DT_CALCRECT);
            DeleteDC(dc);
            assert_eq!(height, 0);
        }
    }

    #[test]
    fn folder_open_defaults_to_the_approved_access() {
        let mut app = profiles::Entry {
            profile: ProfileId([1; 16]),
            label: "Sample Writer".into(),
            edit_granted: false,
            checkpoint_resume: false,
        };
        assert_eq!(preferred_folder_mode(&app), Mode::View);
        app.edit_granted = true;
        assert_eq!(preferred_folder_mode(&app), Mode::Edit);
        assert!(
            FolderOpenChoice::Single {
                label: &app.label,
                can_edit: app.edit_granted,
            }
            .has_open_menu()
        );
    }

    #[test]
    #[ignore = "interactive Windows protected Manage vault fixture"]
    fn protected_manage_vault_fixture() {
        assert_eq!(
            run_folder_fixture(FolderOpenChoice::Single {
                label: "Sample Writer",
                can_edit: false,
            }),
            [FOLDER_MANAGE as usize]
        );
    }

    struct Fixture {
        actions: Vec<usize>,
        details: FileDetails,
        choice: FolderOpenChoice<'static>,
    }

    #[test]
    #[ignore = "interactive Windows split Open fixture"]
    fn folder_open_menu_fixture() {
        assert_eq!(
            run_folder_fixture(FolderOpenChoice::Multiple),
            [MAIN_OPEN, MENU_OPEN_IN, MENU_CHOOSE_APP]
        );
    }

    #[test]
    #[ignore = "interactive Windows one-action editable open fixture"]
    fn folder_direct_open_fixture() {
        assert_eq!(
            run_folder_fixture(FolderOpenChoice::Single {
                label: "Sample Writer",
                can_edit: true,
            }),
            [MAIN_OPEN, MENU_OPEN_IN, CLOSE_FOLDER as usize]
        );
    }

    #[test]
    #[ignore = "interactive Windows confirmed app availability fixture"]
    fn folder_app_availability_fixture() {
        assert_eq!(
            run_folder_fixture(FolderOpenChoice::Unavailable),
            [APP_REQUIREMENTS as usize, CLOSE_FOLDER as usize]
        );
        assert_eq!(
            run_folder_fixture(FolderOpenChoice::Single {
                label: "Sample Writer",
                can_edit: false,
            }),
            [
                OPEN_FILE as usize,
                APP_REQUIREMENTS as usize,
                CLOSE_FOLDER as usize
            ]
        );
    }

    fn run_folder_fixture(choice: FolderOpenChoice<'static>) -> Vec<usize> {
        let mut details = FileDetails::empty();
        details.folder = protected_text("Local vault");
        let name = if matches!(choice, FolderOpenChoice::Unavailable) {
            "Site drawing.dwg"
        } else {
            "Project notes.docx"
        };
        details.rows = [
            (name, 48_000, Some(1_738_012_620)),
            ("Legacy file.txt", 1_024, None),
        ]
        .into_iter()
        .map(|(name, size, date)| {
            let mut row = file_row(name, size).unwrap();
            row.size = folder_size_label(size);
            row.version_date = history_date_label(date.and_then(std::num::NonZeroU64::new));
            row
        })
        .collect();
        let mut fixture = Fixture {
            actions: Vec::new(),
            details,
            choice,
        };
        // SAFETY: The fixture stays live through the message loop.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = w!("MexasafeFolderOpenMenuFixture");
            assert_ne!(
                RegisterClassW(&WNDCLASSW {
                    lpfnWndProc: Some(fixture_proc),
                    hInstance: instance,
                    lpszClassName: class,
                    hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                    ..Default::default()
                }),
                0
            );
            let window = CreateWindowExW(
                0,
                class,
                if choice.show_app_availability() {
                    w!("Mexasafe · App availability fixture")
                } else {
                    w!("Mexasafe · Open menu fixture")
                },
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                718,
                460,
                null_mut(),
                null_mut(),
                instance,
                (&raw mut fixture).cast(),
            );
            assert!(!window.is_null());
            appearance::initialize();
            assert!(build_folder_controls(window, instance));
            folder_status(
                window,
                match choice {
                    FolderOpenChoice::Unavailable => "No approved app supports this file.",
                    FolderOpenChoice::Single { .. } => {
                        "One approved app is available for this file."
                    }
                    _ => "Writer & Viewer can view this file.",
                },
            );
            ShowWindow(GetDlgItem(window, EDIT_FILE), SW_HIDE);
            EnableWindow(
                GetDlgItem(window, APP_REQUIREMENTS),
                i32::from(choice.show_app_availability()),
            );
            EnableWindow(GetDlgItem(window, FOLDER_MANAGE), 1);
            show_folder_open_choice(window, choice, true);
            assert_eq!(
                IsWindowEnabled(GetDlgItem(window, OPEN_FILE)) != 0,
                matches!(
                    choice,
                    FolderOpenChoice::Single {
                        can_edit: false,
                        ..
                    }
                )
            );
            ShowWindow(window, SW_SHOW);
            let mut message = MSG::default();
            while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
                if IsDialogMessageW(window, &message) == 0 {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
            appearance::release();
            UnregisterClassW(class, instance);
        }
        fixture.actions
    }

    unsafe extern "system" fn fixture_proc(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: The fixture stores its state for the life of this test window.
        unsafe {
            let fixture = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut Fixture;
            match message {
                WM_NCCREATE => {
                    let create = &*(lparam as *const CREATESTRUCTW);
                    SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
                }
                WM_SIZE => position_folder_controls(window),
                WM_PAINT if !fixture.is_null() => {
                    let mut bounds = RECT::default();
                    GetClientRect(window, &mut bounds);
                    bounds.bottom = (bounds.bottom - FOOTER_HEIGHT).max(0);
                    let mut paint = PAINTSTRUCT::default();
                    let dc = BeginPaint(window, &mut paint);
                    let mut rows = Vec::new();
                    if !dc.is_null() {
                        let details = &(*fixture).details;
                        SelectObject(dc, appearance::font(false, false));
                        paint_file_listing(
                            dc,
                            bounds,
                            details,
                            false,
                            Some(0),
                            &mut 0,
                            &mut false,
                            &mut rows,
                        );
                        paint_folder_selection(window, dc, &details.rows[0].name);
                    }
                    EndPaint(window, &paint);
                    position_folder_actions(window, (*fixture).choice, Some(0), &rows);
                    return 0;
                }
                WM_DRAWITEM
                    if matches!(
                        wparam as i32,
                        OPEN_FILE | EDIT_FILE | APP_REQUIREMENTS | FOLDER_MANAGE
                    ) =>
                {
                    return appearance::draw_button(lparam);
                }
                WM_CTLCOLORSTATIC if lparam as HWND == GetDlgItem(window, FOLDER_KEY_STATUS) => {
                    return appearance::highlight_control_color(wparam);
                }
                WM_CTLCOLORSTATIC
                    if !fixture.is_null()
                        && lparam as HWND == GetDlgItem(window, APP_STATUS)
                        && matches!((*fixture).choice, FolderOpenChoice::Unavailable) =>
                {
                    return appearance::warning_control_color(wparam);
                }
                WM_COMMAND
                    if !fixture.is_null()
                        && matches!(
                            wparam as i32,
                            CLOSE_FOLDER | APP_REQUIREMENTS | OPEN_FILE | FOLDER_MANAGE
                        ) =>
                {
                    (*fixture).actions.push(wparam);
                    if matches!(wparam as i32, CLOSE_FOLDER | FOLDER_MANAGE) {
                        DestroyWindow(window);
                    } else if wparam == APP_REQUIREMENTS as usize {
                        let entries = match (*fixture).choice {
                            FolderOpenChoice::Single { label, can_edit } => vec![profiles::Entry {
                                profile: ProfileId([1; 16]),
                                label: label.into(),
                                edit_granted: can_edit,
                                checkpoint_resume: false,
                            }],
                            _ => Vec::new(),
                        };
                        super::super::dialogs::show_app_requirements(
                            window,
                            Some(&profiles::Page {
                                entries,
                                more: false,
                            }),
                            super::super::dialogs::AppRequirementsContext::ReadOnly,
                        );
                    }
                    return 0;
                }
                WM_COMMAND if wparam == OPEN_SPLIT as usize && !fixture.is_null() => {
                    (*fixture).actions.push(MAIN_OPEN);
                    return 0;
                }
                WM_NOTIFY if wparam == OPEN_SPLIT as usize && lparam != 0 && !fixture.is_null() => {
                    if let Some(result) = draw_folder_split_notification(window, wparam, lparam) {
                        return result;
                    }
                    let event = &*(lparam as *const NMHDR);
                    if event.code == BCN_DROPDOWN {
                        let (label, multiple) = match (*fixture).choice {
                            FolderOpenChoice::Single { label, .. } => (label, false),
                            _ => ("Writer & Viewer", true),
                        };
                        let app = profiles::Entry {
                            profile: ProfileId([1; 16]),
                            label: label.to_string(),
                            edit_granted: true,
                            checkpoint_resume: false,
                        };
                        let action = folder_open_menu(window, event.hwndFrom, Some(&app), multiple);
                        if action != 0 {
                            (*fixture).actions.push(action);
                            if action == MENU_CHOOSE_APP {
                                DestroyWindow(window);
                            }
                        }
                        return 0;
                    }
                }
                WM_DESTROY => PostQuitMessage(0),
                _ => {}
            }
            DefWindowProcW(window, message, wparam, lparam)
        }
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    struct Fixture {
        history: HistoryView,
        clicked: Vec<i32>,
    }

    #[test]
    #[ignore = "interactive Windows history fixture"]
    fn history_row_actions_fixture() {
        let current = VersionId([0x42; 16]);
        let rows = [VersionId([0x37; 16]), VersionId([0x29; 16])]
            .into_iter()
            .map(|version| {
                let mut row = file_row(&version_label(version), 42).unwrap();
                row.retained = Some(version);
                row.version_date = history_date_label(
                    (version.0[0] == 0x37)
                        .then(|| std::num::NonZeroU64::new(1_738_012_620).unwrap()),
                );
                row
            })
            .collect();
        let mut fixture = Fixture {
            history: HistoryView {
                base: Some(current),
                base_label: protected_text(&version_label(current)),
                base_date: history_date_label(std::num::NonZeroU64::new(1_738_017_720)),
                next: None,
                rows,
                can_restore: true,
            },
            clicked: Vec::new(),
        };
        // SAFETY: The fixture remains live until the test window is destroyed.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = w!("MexasafeHistoryFixture");
            let descriptor = WNDCLASSW {
                lpfnWndProc: Some(fixture_proc),
                hInstance: instance,
                lpszClassName: class,
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                ..Default::default()
            };
            assert_ne!(RegisterClassW(&descriptor), 0);
            appearance::initialize();
            let window = CreateWindowExW(
                0,
                class,
                w!("Mexasafe · Version history fixture"),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                670,
                420,
                null_mut(),
                null_mut(),
                instance,
                (&raw mut fixture).cast(),
            );
            assert!(!window.is_null());
            assert!(build_history_actions(window, instance));
            ShowWindow(window, SW_SHOW);
            let mut message = MSG::default();
            while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            appearance::release();
        }
        assert_eq!(
            fixture.clicked,
            [
                PREVIEW_CURRENT,
                HISTORY_PREVIEW_FIRST,
                HISTORY_RESTORE_FIRST + 1
            ]
        );
    }

    unsafe extern "system" fn fixture_proc(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: The test supplies the fixture and runs its synchronous window loop.
        unsafe {
            if message == WM_NCCREATE {
                let create = &*(lparam as *const CREATESTRUCTW);
                SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
            }
            let fixture = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut Fixture;
            match message {
                WM_PAINT if !fixture.is_null() => {
                    let mut bounds = RECT::default();
                    GetClientRect(window, &mut bounds);
                    let mut paint = PAINTSTRUCT::default();
                    let dc = BeginPaint(window, &mut paint);
                    let mut visible = Vec::new();
                    paint_history(
                        dc,
                        bounds,
                        &protected_text("Project notes.txt"),
                        &(*fixture).history,
                        false,
                        0,
                        None,
                        &mut visible,
                    );
                    EndPaint(window, &paint);
                    position_history_actions(window, &visible, (true, true, true));
                    0
                }
                WM_DRAWITEM => appearance::draw_button(lparam),
                WM_COMMAND if !fixture.is_null() && lparam != 0 => {
                    (*fixture).clicked.push(wparam as u16 as i32);
                    if (*fixture).clicked.len() == 3 {
                        DestroyWindow(window);
                    }
                    0
                }
                WM_DESTROY => {
                    SetWindowLongPtrW(window, GWLP_USERDATA, 0);
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(window, message, wparam, lparam),
            }
        }
    }
}
