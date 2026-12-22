//! WinFsp SDK transport for the opt-in native Windows provider.

use std::{
    collections::BTreeMap,
    ffi::{OsString, c_void},
    io,
    mem::MaybeUninit,
    num::NonZeroU64,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{BorrowedHandle, RawHandle},
    },
    path::{Path, PathBuf},
    ptr::{NonNull, null_mut},
    slice,
    sync::{Arc, Mutex, Weak},
};

use vault_core::storage::manifest::{LastWriteTime, Target};
use vault_protocol::{
    ProfileId, SessionId,
    document::{
        MAX_NAMED_WORKSPACE_STREAM_BYTES,
        edit_workspace::{StreamId, StreamInfo, workspace_stream_key},
    },
};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISALLOW_EXCLUSIVE, FILE_NO_INTERMEDIATE_BUFFERING,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN_NO_RECALL,
};
use windows_sys::Win32::Foundation::{
    FreeLibrary, HMODULE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_ACCESS_DENIED,
    STATUS_DLL_NOT_FOUND, STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY, STATUS_FILE_TOO_LARGE,
    STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR, STATUS_NOT_A_DIRECTORY, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PROCEDURE_NOT_FOUND,
    STATUS_SUCCESS,
};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::{
    Com::CoTaskMemFree,
    LibraryLoader::{GetModuleFileNameW, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFilesX86, SHGetKnownFolderPath};

use crate::windows_security::{
    PinnedApplication, pin_application_image, pin_fixed_ancestors, wide_local_path,
};

use super::super::super::collection_edits::revision_file_time;
use super::super::open::{
    MAX_WORKSPACE_PATH_UNITS, relative_workspace_path, root_workspace_file,
    unsupported_collection_open_options,
};
use super::super::{Error, InvalidNativeOpenReason};
use super::{
    Data, FileHandle, FileRequest, NativeOpen, OpenFile, OpenOrigin, ProviderReadBuffer,
    WinFspWorkspace, WindowsWorkspace,
};

mod collection;
#[cfg(feature = "dokany-pilot")]
pub(crate) mod dokany;
pub(crate) mod protected_mount;
mod protected_origin;
pub(crate) mod protected_remote;
pub(super) use collection::CollectionFiles;

pub(super) struct DeliveryDiagnostics {
    profile: ProfileId,
    session: SessionId,
    pid: u32,
    launch_context: &'static str,
    activity: WorkspaceActivity,
    lookups: u32,
    opens: u32,
    app_lookups: u32,
    app_opens: u32,
    app_file_handles: u32,
    app_directory_handles: u32,
    app_no_token: u32,
    app_lookup_failure: Option<NTSTATUS>,
    app_open_failure: Option<(NTSTATUS, u32)>,
    invalid_open_reason: Option<InvalidNativeOpenReason>,
    read_requests: u32,
    read_failures: u32,
    first_read_failure: Option<NTSTATUS>,
    first_read_failure_pid: Option<u32>,
    root_read_failures: u32,
    non_root_read_failures: u32,
    data_reads: u32,
    #[cfg(test)]
    app_open_detail: Option<String>,
    #[cfg(test)]
    save_callbacks: std::collections::BTreeMap<(u32, NTSTATUS), u32>,
}

#[derive(Default)]
struct WorkspaceActivity {
    opened: u32,
    created: u32,
    writes: u32,
    resizes: u32,
    renames: u32,
    delete_marks: u32,
    flushes: u32,
    open_denials: u32,
    write_denials: u32,
    other_denials: u32,
    unsupported_operations: u16,
    unsupported_open_options: u32,
    helpers: [u32; 8],
}

impl WorkspaceActivity {
    fn record(&mut self, root: u32, request: &Request, status: NTSTATUS, result: &ResultData) {
        let counter = match (request.operation, status) {
            (operation, STATUS_NOT_SUPPORTED) => {
                self.unsupported_operations |= 1u16.checked_shl(operation).unwrap_or_default();
                if operation == 1 {
                    self.unsupported_open_options |= unsupported_collection_open_options(
                        winfsp_create_options(request.options, request.share),
                    );
                }
                return;
            }
            (0 | 1 | 14, STATUS_ACCESS_DENIED) => &mut self.open_denials,
            (4..=8, STATUS_ACCESS_DENIED) => &mut self.write_denials,
            (_, STATUS_ACCESS_DENIED) => &mut self.other_denials,
            (1, STATUS_SUCCESS) if result.handle != 0 => {
                if request.pid != 0
                    && request.pid != root
                    && !self.helpers.contains(&request.pid)
                    && let Some(slot) = self.helpers.iter_mut().find(|slot| **slot == 0)
                {
                    *slot = request.pid;
                }
                if result.transferred != 0 {
                    &mut self.created
                } else {
                    &mut self.opened
                }
            }
            (4, STATUS_SUCCESS) => &mut self.writes,
            (5, STATUS_SUCCESS) => &mut self.resizes,
            (6, STATUS_SUCCESS) => &mut self.renames,
            (7, STATUS_SUCCESS) if request.options != 0 => &mut self.delete_marks,
            (8, STATUS_SUCCESS) => &mut self.flushes,
            _ => return,
        };
        *counter = counter.saturating_add(1);
    }

    fn summary(&self, session: SessionId, root: u32) -> String {
        let helpers = self
            .helpers
            .iter()
            .filter(|&&pid| pid != 0)
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "session={:032x} root_pid={root} helpers={helpers} opened={} created={} writes={} resizes={} renames={} delete_marks={} flushes={} open_denials={} write_denials={} other_denials={}",
            u128::from_be_bytes(session.0),
            self.opened,
            self.created,
            self.writes,
            self.resizes,
            self.renames,
            self.delete_marks,
            self.flushes,
            self.open_denials,
            self.write_denials,
            self.other_denials,
        )
    }

    fn unsupported_summary(&self) -> Option<String> {
        (self.unsupported_operations != 0).then(|| {
            format!(
                "unsupported={:04x}:{:06x}",
                self.unsupported_operations, self.unsupported_open_options
            )
        })
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT, FILE_WRITE_THROUGH,
    };

    #[test]
    fn revision_fingerprint_binds_the_vault_resource_and_version_across_sessions() {
        use crate::coordinator::DocumentTarget;
        use vault_protocol::{ResourceId, VaultId, VersionId};

        let target = DocumentTarget {
            session: SessionId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
        };
        let version = VersionId([4; 16]);
        let fingerprint = |target, version| {
            let mut text = String::new();
            append_revision_fingerprint(&mut text, target, version);
            text
        };
        let expected = fingerprint(target, version);
        assert_eq!(expected.len(), 64);
        assert_eq!(
            expected,
            fingerprint(
                DocumentTarget {
                    session: SessionId([5; 16]),
                    ..target
                },
                version
            ),
        );
        assert_ne!(
            expected,
            fingerprint(
                DocumentTarget {
                    vault: VaultId([6; 16]),
                    ..target
                },
                version
            ),
        );
        assert_ne!(
            expected,
            fingerprint(
                DocumentTarget {
                    resource: ResourceId([7; 16]),
                    ..target
                },
                version
            ),
        );
        assert_ne!(expected, fingerprint(target, VersionId([8; 16])));
    }

    #[test]
    fn delivery_diagnostics_distinguish_app_opens_and_provider_reads() {
        let mut diagnostics =
            DeliveryDiagnostics::new(ProfileId([1; 16]), SessionId([2; 16]), 20, "fixture");
        let mut request = Request {
            operation: 1,
            pid: 20,
            token: null_mut(),
            name: std::ptr::null(),
            handle: 0,
            offset: 0,
            access: 0,
            share: 0,
            options: 0,
            length: 0,
            buffer: null_mut(),
        };
        let mut response = ResultData {
            handle: 0,
            id: 0,
            length: 0,
            transferred: 0,
            directory: 0,
        };
        diagnostics.observe(&request, STATUS_SUCCESS, &response);
        response.handle = 1;
        diagnostics.observe(&request, STATUS_SUCCESS, &response);
        response.directory = 1;
        diagnostics.observe(&request, STATUS_SUCCESS, &response);
        request.pid = 21;
        diagnostics.observe(&request, STATUS_IO_DEVICE_ERROR, &response);
        request.pid = 20;
        request.options = FILE_DIRECTORY_FILE;
        diagnostics.observe(&request, STATUS_ACCESS_DENIED, &response);
        request.options = FILE_NON_DIRECTORY_FILE;
        diagnostics.observe(&request, STATUS_INVALID_PARAMETER, &response);

        assert_eq!(diagnostics.opens, 6);
        assert_eq!(diagnostics.app_opens, 5);
        assert_eq!(diagnostics.app_file_handles, 1);
        assert_eq!(diagnostics.app_directory_handles, 1);
        let report = diagnostics.delivery_report("dokany");
        assert!(report.contains(" open_failure=0xc0000022 "));
        assert!(report.contains(" workspace_provider=dokany first_failed_open_intent=directory"));
        assert!(!report.contains(" invalid_open_reason="));
        let mut typed_failure =
            DeliveryDiagnostics::new(ProfileId([1; 16]), SessionId([2; 16]), 20, "fixture");
        typed_failure.observe(&request, STATUS_FILE_IS_A_DIRECTORY, &response);
        request.options = FILE_DIRECTORY_FILE;
        typed_failure.observe(&request, STATUS_NOT_A_DIRECTORY, &response);
        assert_eq!(
            typed_failure.invalid_open_reason,
            Some(InvalidNativeOpenReason::FileIsDirectory)
        );
        let typed_report = typed_failure.delivery_report("winfsp-local");
        assert!(typed_report.contains(" open_failure=0xc00000ba "));
        assert!(typed_report.contains(" invalid_open_reason=entry-type-mismatch "));
        assert!(typed_report.contains(" first_failed_open_intent=regular-file "));
        assert!(typed_report.ends_with(" save_callbacks={}"));
        assert_eq!(diagnostics.read_requests, 0);
        assert_eq!(diagnostics.first_read_failure, None);

        request.operation = 3;
        request.pid = 0;
        diagnostics.observe(&request, STATUS_SUCCESS, &response);
        diagnostics.observe(&request, STATUS_END_OF_FILE, &response);
        assert_eq!(diagnostics.read_requests, 2);
        assert_eq!(diagnostics.data_reads, 0);
        assert_eq!(diagnostics.read_failures, 0);

        diagnostics.observe(&request, STATUS_ACCESS_DENIED, &response);
        diagnostics.observe(&request, STATUS_IO_DEVICE_ERROR, &response);
        response.transferred = 8;
        diagnostics.observe(&request, STATUS_SUCCESS, &response);
        assert_eq!(diagnostics.read_requests, 5);
        assert_eq!(diagnostics.data_reads, 1);
        assert_eq!(diagnostics.read_failures, 2);
        assert_eq!(diagnostics.first_read_failure, Some(STATUS_ACCESS_DENIED));
        assert_eq!(diagnostics.first_read_failure_pid, Some(0));
        request.pid = 20;
        diagnostics.observe(&request, STATUS_IO_DEVICE_ERROR, &response);
        request.pid = 21;
        diagnostics.observe(&request, STATUS_ACCESS_DENIED, &response);
        assert_eq!(diagnostics.read_failures, 4);
        assert_eq!(diagnostics.root_read_failures, 1);
        assert_eq!(diagnostics.non_root_read_failures, 3);
        assert_eq!(diagnostics.first_read_failure_pid, Some(0));
        assert!(
            diagnostics.delivery_report("dokany").contains(
                " first_read_failure_pid=0 root_read_failures=1 non_root_read_failures=3"
            )
        );
    }

    #[test]
    fn unsupported_activity_keeps_operations_distinct_from_access_denials() {
        let mut activity = WorkspaceActivity::default();
        let mut request = Request {
            operation: 1,
            pid: 20,
            token: null_mut(),
            name: std::ptr::null(),
            handle: 0,
            offset: 0,
            access: 0,
            share: FILE_SHARE_READ,
            options: (1 << 24)
                | FILE_DIRECTORY_FILE
                | FILE_OPEN_FOR_BACKUP_INTENT
                | FILE_OPEN_NO_RECALL
                | FILE_DISALLOW_EXCLUSIVE
                | FILE_WRITE_THROUGH,
            length: 0,
            buffer: null_mut(),
        };
        let response = ResultData {
            handle: 0,
            id: 0,
            length: 0,
            transferred: 0,
            directory: 0,
        };
        activity.record(20, &request, STATUS_ACCESS_DENIED, &response);
        assert_eq!(activity.open_denials, 1);
        assert!(activity.unsupported_summary().is_none());
        activity.record(20, &request, STATUS_NOT_SUPPORTED, &response);
        request.operation = 15;
        activity.record(20, &request, STATUS_NOT_SUPPORTED, &response);
        assert_eq!(
            activity.unsupported_summary().as_deref(),
            Some("unsupported=8002:000002")
        );
    }
}

impl DeliveryDiagnostics {
    pub(super) fn for_workspace(workspace: &WindowsWorkspace) -> Option<Self> {
        Some(Self::new(
            workspace.peer.live_execution().ok()?.profile,
            workspace.target().session,
            workspace.peer.winfsp_diagnostic_pid(),
            workspace.peer.diagnostic_launch_context(),
        ))
    }

    fn new(profile: ProfileId, session: SessionId, pid: u32, launch_context: &'static str) -> Self {
        Self {
            profile,
            session,
            pid,
            launch_context,
            activity: WorkspaceActivity::default(),
            lookups: 0,
            opens: 0,
            app_lookups: 0,
            app_opens: 0,
            app_file_handles: 0,
            app_directory_handles: 0,
            app_no_token: 0,
            app_lookup_failure: None,
            app_open_failure: None,
            invalid_open_reason: None,
            read_requests: 0,
            read_failures: 0,
            first_read_failure: None,
            first_read_failure_pid: None,
            root_read_failures: 0,
            non_root_read_failures: 0,
            data_reads: 0,
            #[cfg(test)]
            app_open_detail: None,
            #[cfg(test)]
            save_callbacks: Default::default(),
        }
    }

    fn observe(&mut self, request: &Request, status: NTSTATUS, result: &ResultData) {
        self.activity.record(self.pid, request, status, result);
        // ADR 0776: distinguish the actual save callback from ordinary probe failures.
        #[cfg(test)]
        if matches!(request.operation, 4..=8 | 11) {
            let count = self
                .save_callbacks
                .entry((request.operation, status))
                .or_default();
            *count = count.saturating_add(1);
        }
        let approved_process = request.pid == self.pid;
        if approved_process && request.token.is_null() && request.operation <= 1 {
            self.app_no_token = self.app_no_token.saturating_add(1);
        }
        match request.operation {
            0 => {
                self.lookups = self.lookups.saturating_add(1);
                if approved_process {
                    self.app_lookups = self.app_lookups.saturating_add(1);
                    if status != STATUS_SUCCESS && status != STATUS_OBJECT_NAME_NOT_FOUND {
                        self.app_lookup_failure.get_or_insert(status);
                    }
                }
            }
            1 => {
                self.opens = self.opens.saturating_add(1);
                if approved_process {
                    self.app_opens = self.app_opens.saturating_add(1);
                    if status == STATUS_SUCCESS && result.handle != 0 {
                        let counter = if result.directory == 0 {
                            &mut self.app_file_handles
                        } else {
                            &mut self.app_directory_handles
                        };
                        *counter = counter.saturating_add(1);
                    } else if status != STATUS_SUCCESS && self.app_open_failure.is_none() {
                        self.app_open_failure = Some((status, request.options));
                        // Collection paths can return the typed status directly.
                        self.invalid_open_reason = self.invalid_open_reason.or(match status {
                            STATUS_NOT_A_DIRECTORY => Some(InvalidNativeOpenReason::NotADirectory),
                            STATUS_FILE_IS_A_DIRECTORY => {
                                Some(InvalidNativeOpenReason::FileIsDirectory)
                            }
                            _ => None,
                        });
                    }
                }
            }
            3 => {
                // A provider can receive buffered reads without the root app PID.
                self.read_requests = self.read_requests.saturating_add(1);
                match status {
                    STATUS_SUCCESS if result.transferred != 0 => {
                        self.data_reads = self.data_reads.saturating_add(1);
                    }
                    STATUS_SUCCESS | STATUS_END_OF_FILE => {}
                    _ => {
                        self.read_failures = self.read_failures.saturating_add(1);
                        self.first_read_failure.get_or_insert(status);
                        self.first_read_failure_pid.get_or_insert(request.pid);
                        // A different PID is an observation, not an admitted helper identity.
                        let failures = if approved_process {
                            &mut self.root_read_failures
                        } else {
                            &mut self.non_root_read_failures
                        };
                        *failures = failures.saturating_add(1);
                    }
                }
            }
            _ => {}
        }
    }

    fn publish_delivery(&self, kind: &str, provider: &str) {
        crate::host::publish_workspace_delivery_diagnostics(
            self.profile,
            kind,
            &self.delivery_report(provider),
        );
    }

    fn delivery_report(&self, provider: &str) -> String {
        let (open_failure, open_options) = self.app_open_failure.unwrap_or((STATUS_SUCCESS, 0));
        let report = format!(
            "lookups={} opens={} app_lookups={} app_opens={} file_opens={} app_missing_token={} lookup_failure={:#010x} open_failure={:#010x} data_reads={} regular_file_opens={} subdirectory_opens={}",
            self.lookups,
            self.opens,
            self.app_lookups,
            self.app_opens,
            self.app_file_handles
                .saturating_add(self.app_directory_handles),
            self.app_no_token,
            self.app_lookup_failure.unwrap_or(STATUS_SUCCESS),
            open_failure,
            self.data_reads,
            self.app_file_handles,
            self.app_directory_handles,
        );
        let report = match self.invalid_open_reason {
            Some(reason) => {
                let code = match reason {
                    InvalidNativeOpenReason::Path => "invalid-path",
                    InvalidNativeOpenReason::NamedStreamPath => "named-stream-path",
                    InvalidNativeOpenReason::FileIsDirectory
                    | InvalidNativeOpenReason::NotADirectory => "entry-type-mismatch",
                    InvalidNativeOpenReason::DeleteOnCloseAccess => {
                        "delete-on-close-without-delete"
                    }
                    InvalidNativeOpenReason::OverwriteAccess => "overwrite-without-write-data",
                };
                format!("{report} invalid_open_reason={code}")
            }
            None => report,
        };
        let report = format!(
            "{report} read_requests={} read_failures={} first_read_failure={:#010x} session={:032x} workspace_provider={provider}",
            self.read_requests,
            self.read_failures,
            self.first_read_failure.unwrap_or(STATUS_SUCCESS),
            u128::from_be_bytes(self.session.0),
        );
        let report = if self.app_open_failure.is_some() {
            let intent = match open_options & (FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE) {
                FILE_DIRECTORY_FILE => "directory",
                FILE_NON_DIRECTORY_FILE => "regular-file",
                0 => "unspecified",
                _ => "conflicting",
            };
            format!("{report} first_failed_open_intent={intent}")
        } else {
            report
        };
        let report = format!(
            "{report} first_read_failure_pid={} root_read_failures={} non_root_read_failures={}",
            self.first_read_failure_pid.unwrap_or(0),
            self.root_read_failures,
            self.non_root_read_failures,
        );
        #[cfg(test)]
        let report = match &self.app_open_detail {
            Some(detail) => format!("{report} app_open_detail={detail}"),
            None => report,
        };
        #[cfg(test)]
        let report = format!("{report} save_callbacks={:?}", self.save_callbacks);
        report
    }
    fn publish_activity(&self, provider: &str, workspace: &WinFspWorkspace) {
        let summary = self.activity.summary(self.session, self.pid);
        let saved = workspace
            .authority
            .last_open_save(self.session)
            .ok()
            .flatten();
        let durable_save = if saved.is_some() {
            " durable_save=confirmed"
        } else {
            ""
        };
        let delivery = if workspace.workspace.delivered {
            "confirmed"
        } else {
            "pending"
        };
        let mut report = format!(
            "{summary} data_reads={} launch_context={} delivery={delivery}{durable_save}",
            self.data_reads, self.launch_context
        );
        if let Some(observed) = &workspace.workspace.launch_observation {
            use std::fmt::Write;
            let _ = write!(report, " launch_form={} app_sha256=", observed.form);
            for byte in observed.build {
                let _ = write!(report, "{byte:02x}");
            }
            if let Some(extension) = observed.extension {
                report.push_str(" extension_sha256=");
                for byte in extension {
                    let _ = write!(report, "{byte:02x}");
                }
            }
            let target = workspace.workspace.target();
            if let Some(version) = workspace.workspace.initial_durable_delivery {
                report.push_str(" opened_revision=");
                append_revision_fingerprint(&mut report, target, version);
            }
            if let Some(version) = saved {
                report.push_str(" saved_revision=");
                append_revision_fingerprint(&mut report, target, version);
            }
            if let Some(revision) = observed.profile_revision {
                report.push_str(" profile_revision=");
                for byte in revision {
                    let _ = write!(report, "{byte:02x}");
                }
            }
        }
        if let Some(unsupported) = self.activity.unsupported_summary() {
            report.push(' ');
            report.push_str(&unsupported);
        }
        crate::host::publish_workspace_activity(self.profile, provider, &report);
        if let Some(worker) = &workspace.workspace.worker
            && let Some(report) = worker.resource_provenance_report(provider)
        {
            crate::host::publish_workspace_delivery_diagnostics(
                self.profile,
                "resource-provenance",
                &report,
            );
        }
        if let Some(worker) = &workspace.workspace.worker
            && let Some(report) =
                worker.resource_requirements_report(provider, workspace.workspace.capacity)
        {
            crate::host::publish_workspace_delivery_diagnostics(
                self.profile,
                "resource-requirements",
                &report,
            );
        }
    }
}

fn append_revision_fingerprint(
    report: &mut String,
    target: crate::coordinator::DocumentTarget,
    version: vault_protocol::VersionId,
) {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    let mut hash = Sha256::new();
    hash.update(b"mexasafe-workspace-revision-v1");
    hash.update(target.vault.0);
    hash.update(target.resource.0);
    hash.update(version.0);
    for byte in hash.finalize() {
        let _ = write!(report, "{byte:02x}");
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Request {
    operation: u32,
    pid: u32,
    token: RawHandle,
    name: *const u16,
    handle: u64,
    offset: u64,
    access: u32,
    share: u32,
    options: u32,
    length: u32,
    buffer: *mut u8,
}

/// Mirrors `MX_RESULT` in `workspace_callback.h` field for field.
#[repr(C)]
struct ResultData {
    handle: u64,
    length: u64,
    id: u32,
    transferred: u32,
    directory: u32,
}

const _: () = assert!(std::mem::size_of::<ResultData>() == 32);
const _: () = assert!(std::mem::offset_of!(ResultData, id) == 16);

#[repr(C)]
struct DirectoryEntry {
    id: u32,
    directory: u32,
    length: u64,
    revision_time: u64,
    name: [u16; 256],
}

const DIRECTORY_PAGE_ENTRIES: u32 = 32;

type Progress = Option<unsafe extern "C" fn(*mut c_void) -> i32>;
type NativeCallback = unsafe extern "C" fn(
    *const c_void,
    *const Request,
    *mut ResultData,
    Progress,
    *mut c_void,
) -> NTSTATUS;

unsafe extern "C" {
    fn mx_winfsp_bind_runtime(module: HMODULE) -> i32;
    fn mx_winfsp_available(loopback: i32) -> i32;
    fn mx_winfsp_start(
        path: *const u16,
        prefix: *const u16,
        sddl: *const u16,
        mount_sddl: *const u16,
        volume_directory: *const u16,
        volume_serial: u32,
        callback: NativeCallback,
        state: *const c_void,
        debug: i32,
        mount: *mut *mut c_void,
        stage: *mut u32,
    ) -> NTSTATUS;
    fn mx_winfsp_stop(mount: *mut c_void);
    fn mx_winfsp_alive(mount: *mut c_void) -> i32;
}

type RuntimeError = (&'static str, NTSTATUS);

fn next_volume_serial() -> io::Result<u32> {
    // Keep file identities distinct across mounts in this broker. A random
    // starting value avoids a fixed sequence across broker restarts.
    static LAST_SERIAL: Mutex<Option<u32>> = Mutex::new(None);
    let mut previous = LAST_SERIAL
        .lock()
        .map_err(|_| io::Error::other("workspace volume serial lock poisoned"))?;
    let serial = match *previous {
        Some(serial) => serial.wrapping_add(1).max(1),
        None => getrandom::u32().map_err(io::Error::other)?.max(1),
    };
    *previous = Some(serial);
    Ok(serial)
}

pub(crate) fn available(loopback: bool) -> bool {
    // SAFETY: the successful bind pins the WinFsp runtime before the no-mount preflight.
    require_runtime().is_ok() && unsafe { mx_winfsp_available(loopback.into()) != 0 }
}

fn require_runtime() -> Result<(), RuntimeError> {
    static RUNTIME: Mutex<Option<PinnedApplication>> = Mutex::new(None);
    let mut runtime = RUNTIME
        .lock()
        .map_err(|_| ("winfsp-provider-initialization", STATUS_ACCESS_DENIED))?;
    // Only retain a successful bind so a later request can retry an unavailable provider.
    if runtime.is_none() {
        *runtime = Some(load_runtime()?);
    }
    Ok(())
}

fn load_runtime() -> Result<PinnedApplication, RuntimeError> {
    let dll = if cfg!(target_arch = "aarch64") {
        "winfsp-a64.dll"
    } else {
        "winfsp-x64.dll"
    };
    let mut directory = null_mut();
    // SAFETY: Windows supplies a terminated allocation for this machine known folder.
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFilesX86, 0, null_mut(), &mut directory) };
    if result < 0 || directory.is_null() {
        // SAFETY: Windows permits freeing its returned pointer, including null.
        unsafe { CoTaskMemFree(directory.cast()) };
        return Err(("winfsp-program-files", STATUS_DLL_NOT_FOUND));
    }
    // SAFETY: a successful known-folder result is readable through its terminator.
    let installation = unsafe {
        let mut length = 0;
        while *directory.add(length) != 0 {
            length += 1;
        }
        let path = PathBuf::from(OsString::from_wide(slice::from_raw_parts(
            directory, length,
        )));
        CoTaskMemFree(directory.cast());
        path.join("WinFsp")
    };
    let _installation = pin_fixed_ancestors(&installation.join(dll))
        .map_err(|_| ("winfsp-installation-identity", STATUS_ACCESS_DENIED))?;
    let root = std::fs::canonicalize(&installation)
        .map_err(|_| ("winfsp-installation-path", STATUS_DLL_NOT_FOUND))?;
    // WinFsp updates point its bin junction to a versioned directory under this installation.
    let path = std::fs::canonicalize(installation.join("bin").join(dll))
        .map_err(|_| ("winfsp-provider-path", STATUS_DLL_NOT_FOUND))?;
    if !path.starts_with(root) || path.file_name() != Some(std::ffi::OsStr::new(dll)) {
        return Err(("winfsp-provider-path", STATUS_ACCESS_DENIED));
    }
    let pinned = pin_application_image(&path, None)
        .map_err(|_| ("winfsp-provider-identity", STATUS_ACCESS_DENIED))?;
    // SHA-256 of the Navimatics LLC leaf certificate in the qualified WinFsp 2.2 runtime.
    const WINFSP_PUBLISHER: [u8; 32] = [
        0x2d, 0x64, 0x34, 0x83, 0x63, 0x3d, 0xc5, 0x19, 0x67, 0xb4, 0x04, 0x6e, 0x0a, 0x9f, 0xc3,
        0xf7, 0xfb, 0xf2, 0xd7, 0xd5, 0xa0, 0x90, 0x80, 0x26, 0x9a, 0x3d, 0xf6, 0x17, 0x3b, 0x36,
        0xf7, 0x1f,
    ];
    if !pinned.matches_publisher(WINFSP_PUBLISHER).unwrap_or(false) {
        return Err(("winfsp-provider-publisher", STATUS_ACCESS_DENIED));
    }
    bind_provider_runtime(&path, mx_winfsp_bind_runtime).map_err(|error| match error {
        ProviderBindingError::InvalidPath => ("winfsp-provider-path", STATUS_ACCESS_DENIED),
        ProviderBindingError::Load(error) => {
            if cfg!(test) {
                eprintln!("LoadLibraryExW failed: {error}");
            }
            ("winfsp-provider-load", STATUS_DLL_NOT_FOUND)
        }
        ProviderBindingError::UnexpectedPath => ("winfsp-loaded-path", STATUS_ACCESS_DENIED),
        ProviderBindingError::MissingExports => {
            ("winfsp-provider-exports", STATUS_PROCEDURE_NOT_FOUND)
        }
        ProviderBindingError::IncompatibleVersion => {
            ("winfsp-provider-version", STATUS_NOT_SUPPORTED)
        }
    })?;
    Ok(pinned)
}

#[derive(Debug)]
enum ProviderBindingError {
    InvalidPath,
    Load(std::io::Error),
    UnexpectedPath,
    MissingExports,
    IncompatibleVersion,
}

fn bind_provider_runtime(
    path: &Path,
    bind: unsafe extern "C" fn(HMODULE) -> i32,
) -> Result<(), ProviderBindingError> {
    let expected = wide_local_path(path).map_err(|_| ProviderBindingError::InvalidPath)?;
    // SAFETY: This is the pinned, absolute provider path. The process search path is unused.
    let module =
        unsafe { LoadLibraryExW(expected.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(ProviderBindingError::Load(std::io::Error::last_os_error()));
    }
    let mut loaded = vec![0; expected.len()];
    // SAFETY: the module is owned by this load and the buffer is writable.
    let length =
        unsafe { GetModuleFileNameW(module, loaded.as_mut_ptr(), loaded.len() as u32) } as usize;
    let exact_path = length == expected.len() - 1
        && String::from_utf16_lossy(&loaded[..length])
            .eq_ignore_ascii_case(&String::from_utf16_lossy(&expected[..length]));
    let error = if exact_path {
        // SAFETY: the binder receives the verified module. A successful bind retains it.
        match unsafe { bind(module) } {
            1 => return Ok(()),
            0 => ProviderBindingError::MissingExports,
            _ => ProviderBindingError::IncompatibleVersion,
        }
    } else {
        ProviderBindingError::UnexpectedPath
    };
    // SAFETY: no provider mount can use a module that failed verification or binding.
    unsafe { FreeLibrary(module) };
    Err(error)
}

pub struct Mount {
    native: NonNull<c_void>,
    provider: &'static str,
    _state: Arc<Mutex<WinFspWorkspace>>,
    _callback: Box<CallbackState>,
    _volume_directory: Vec<u16>,
}

struct CallbackState {
    workspace: Arc<Mutex<WinFspWorkspace>>,
    peer: Arc<crate::isolation::windows::WorkspacePeer>,
    work_generation: std::sync::atomic::AtomicU64,
}

impl CallbackState {
    fn new(workspace: WinFspWorkspace) -> Box<Self> {
        let peer = workspace.workspace.retain_peer();
        Box::new(Self {
            workspace: Arc::new(Mutex::new(workspace)),
            peer,
            work_generation: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

pub(crate) enum MountLocation<'a> {
    // ADR 0776: installed local slots use the signed disk mount.
    Disk(&'a Path, Option<&'a str>),
    LocalUnc(&'a str, &'a Path),
}

// SAFETY: moving the unique owner does not change the boxed callback state.
// The WinFsp mount and dispatcher use process-wide handles, and stop joins them.
unsafe impl Send for Mount {}

impl Mount {
    #[cfg(test)]
    pub(crate) fn fixture_delivery_counts(&self) -> Option<(u32, u32)> {
        let state = self._state.lock().ok()?;
        let diagnostics = state.diagnostics.as_ref()?;
        Some((diagnostics.lookups, diagnostics.opens))
    }

    pub(crate) fn settlement_state(&self) -> Weak<Mutex<WinFspWorkspace>> {
        Arc::downgrade(&self._state)
    }

    pub(crate) fn settle_collection(
        &self,
        caller: super::super::ExecutionIdentity,
        deadline: std::time::Instant,
    ) -> Result<bool, super::super::WorkspaceError> {
        settle_collection(&self._state, caller, deadline)
    }
    /// The file DACL must grant the service and the isolated app access.
    pub(crate) fn start(
        location: MountLocation<'_>,
        sddl: &str,
        workspace: WinFspWorkspace,
    ) -> Result<Self, (&'static str, NTSTATUS)> {
        if sddl.contains('\0') {
            return Err(("winfsp-configuration", STATUS_INVALID_PARAMETER));
        }
        require_runtime()?;
        // Query the backing directory so volume metadata never recurses into
        // this mount. The native provider borrows the string until teardown.
        let volume_directory = match &location {
            MountLocation::Disk(path, _) => path.parent(),
            MountLocation::LocalUnc(_, backing) => Some(*backing),
        }
        .filter(|path| path.is_absolute() && !path.as_os_str().encode_wide().any(|unit| unit == 0))
        .ok_or(("winfsp-backing-volume", STATUS_INVALID_PARAMETER))?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
        let (path, prefix, mount_sddl) = match location {
            MountLocation::Disk(path, descriptor)
                if path.is_absolute()
                    && !path.as_os_str().encode_wide().any(|unit| unit == 0)
                    && descriptor.is_none_or(|sddl| !sddl.contains('\0')) =>
            {
                (
                    Some(
                        path.as_os_str()
                            .encode_wide()
                            .chain([0])
                            .collect::<Vec<_>>(),
                    ),
                    None,
                    descriptor.map(|sddl| sddl.encode_utf16().chain([0]).collect::<Vec<_>>()),
                )
            }
            MountLocation::LocalUnc(path, _) if local_unc_root(path) => (
                None,
                Some(path[1..].encode_utf16().chain([0]).collect::<Vec<_>>()),
                None,
            ),
            _ => return Err(("winfsp-configuration", STATUS_INVALID_PARAMETER)),
        };
        let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let volume_serial =
            next_volume_serial().map_err(|_| ("winfsp-volume-serial", STATUS_IO_DEVICE_ERROR))?;
        let context = CallbackState::new(workspace);
        let mut native = null_mut();
        let mut stage = 0;
        // SAFETY: strings and out pointer stay live for start. The state remains
        // allocated until after stop synchronizes dispatcher exit.
        let status = unsafe {
            mx_winfsp_start(
                path.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
                prefix.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
                sddl.as_ptr(),
                mount_sddl.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
                volume_directory.as_ptr(),
                volume_serial,
                callback,
                (&raw const *context).cast(),
                i32::from(cfg!(test) && std::env::var_os("MEXASAFE_WINFSP_TEST_TRACE").is_some()),
                &mut native,
                &mut stage,
            )
        };
        if status != STATUS_SUCCESS {
            let operation = match stage {
                1 => "winfsp-create-filesystem",
                2 => "winfsp-set-mount-point",
                3 => "winfsp-start-dispatcher",
                _ => "winfsp-configuration",
            };
            return Err((operation, status));
        }
        Ok(Self {
            native: NonNull::new(native).ok_or(("winfsp-mount-handle", STATUS_IO_DEVICE_ERROR))?,
            provider: if prefix.is_some() {
                "winfsp-loopback"
            } else {
                "winfsp-local"
            },
            _state: Arc::clone(&context.workspace),
            _callback: context,
            _volume_directory: volume_directory,
        })
    }

    pub(crate) fn is_alive(&self) -> bool {
        // SAFETY: the mount stays live and the C shim reads its atomic stop flag.
        unsafe { mx_winfsp_alive(self.native.as_ptr()) != 0 }
    }
}

fn settle_collection(
    state: &Mutex<WinFspWorkspace>,
    caller: super::super::ExecutionIdentity,
    deadline: std::time::Instant,
) -> Result<bool, super::super::WorkspaceError> {
    let check = || {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    };
    try_settlement(state, |workspace, authority| {
        workspace.settle_collection(authority, caller, &check)
    })
}

pub(crate) fn retry_held_collection_save(
    state: &Mutex<WinFspWorkspace>,
    caller: super::super::ExecutionIdentity,
    check: &dyn Fn() -> std::io::Result<()>,
) -> Result<(), super::super::WorkspaceError> {
    loop {
        check().map_err(super::super::OpenError::Delivery)?;
        match try_settlement(state, |workspace, authority| {
            workspace.retry_held_collection_save(authority, caller, check)
        }) {
            Ok(true) => return Ok(()),
            Ok(false)
            | Err(super::super::OpenError::Document(super::super::DocumentError::SaveBusy)) => {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(error) => return Err(error),
        }
    }
}

fn try_settlement(
    state: &Mutex<WinFspWorkspace>,
    settle: impl FnOnce(
        &mut WindowsWorkspace,
        &super::Coordinator,
    ) -> Result<(), super::super::WorkspaceError>,
) -> Result<bool, super::super::WorkspaceError> {
    let mut state = match state.try_lock() {
        Ok(state) => state,
        Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Err(super::super::OpenError::Delivery(
                std::io::ErrorKind::Other.into(),
            ));
        }
    };
    let WinFspWorkspace {
        authority,
        workspace,
        ..
    } = &mut *state;
    settle(workspace, authority)?;
    Ok(true)
}

// VLC 3.x drops a literal "localhost" authority when it decodes a file URI.
// Use the numeric loopback so the share stays a UNC path after conversion.
const LOOPBACK_MOUNT_PREFIX: &str = r"\\127.0.0.1\Mexasafe-";

pub(crate) fn local_unc_root(path: &str) -> bool {
    path.strip_prefix(LOOPBACK_MOUNT_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

pub(crate) fn new_local_unc_root() -> std::io::Result<String> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
    Ok(format!(
        "{LOOPBACK_MOUNT_PREFIX}{:032x}",
        u128::from_le_bytes(nonce)
    ))
}

pub(crate) fn local_unc_available(root: &str) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_BAD_NET_NAME, ERROR_BAD_NETPATH};

    local_unc_root(root)
        && std::fs::symlink_metadata(root).is_err_and(|error| {
            error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error().is_some_and(|code| {
                    code == ERROR_BAD_NETPATH as i32 || code == ERROR_BAD_NET_NAME as i32
                })
        })
}

pub(crate) fn slot_available(root: &str) -> bool {
    std::fs::symlink_metadata(root).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(test)]
pub(crate) fn registered_fixture_root(path: &str) -> bool {
    use std::path::{Component, Prefix};

    let mut parts = Path::new(path).components();
    matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && matches!(parts.next(), Some(Component::RootDir))
        && matches!(parts.next(), Some(Component::Normal(_)))
        && parts.all(|part| matches!(part, Component::Normal(_)))
        && !path.contains('\0')
}

impl Drop for Mount {
    fn drop(&mut self) {
        // SAFETY: this instance owns the live mount and still owns callback state.
        unsafe { mx_winfsp_stop(self.native.as_ptr()) };
        if let Ok(workspace) = self._state.lock()
            && let Some(diagnostics) = &workspace.diagnostics
        {
            diagnostics.publish_activity(self.provider, &workspace);
            if diagnostics.data_reads == 0
                || diagnostics.read_failures != 0
                || option_env!("MEXASAFE_WINFSP_DELIVERY_DIAGNOSTICS") == Some("1")
            {
                diagnostics.publish_delivery("winfsp-delivery", self.provider);
            }
        }
    }
}

/// The drive a mount reports volume details for. The service account cannot
/// open the mount's parent when that is in a user's profile, and refusing these
/// queries breaks `GetFileInformationByHandle` and free-space checks in apps.
fn volume_root(path: &std::path::Path) -> std::io::Result<Vec<u16>> {
    // `ancestors` always yields at least the path itself.
    wide_local_path(path.ancestors().last().unwrap_or(path))
}

#[test]
fn volume_details_come_from_the_drive_not_the_private_parent() {
    let root = volume_root(std::path::Path::new(r"C:\Users\Someone\Documents\Work")).unwrap();
    assert_eq!(root, r"C:\".encode_utf16().chain([0]).collect::<Vec<_>>());
}

unsafe extern "C" fn callback(
    state: *const c_void,
    request: *const Request,
    response: *mut ResultData,
    progress: Progress,
    progress_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: WinFsp supplies its live state and distinct stack records.
    unsafe { dispatch_callback(state, request, response, false, progress, progress_context) }
}

#[cfg(feature = "dokany-pilot")]
unsafe extern "C" fn dokany_callback(
    state: *const c_void,
    request: *const Request,
    response: *mut ResultData,
    progress: Progress,
    progress_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: Dokany supplies its live state and distinct stack records.
    unsafe { dispatch_callback(state, request, response, true, progress, progress_context) }
}

unsafe fn dispatch_callback(
    state: *const c_void,
    request: *const Request,
    response: *mut ResultData,
    dokany_request: bool,
    progress: Progress,
    progress_context: *mut c_void,
) -> NTSTATUS {
    use std::sync::{TryLockError, atomic::Ordering};
    let request_arrival = super::super::super::admission::request_arrival();
    // SAFETY: the mounted C shim passes its live state and distinct stack records.
    let (state, request, response) =
        unsafe { (&*state.cast::<CallbackState>(), &*request, &mut *response) };
    if request.operation <= 1
        && let Ok(origin) = request.origin(request_arrival)
    {
        state
            .peer
            .await_successor_open(origin.pid, Some(origin.effective_token), request_arrival);
    } else if dokany_request && request.operation == 14 {
        state
            .peer
            .await_successor_open(request.pid, None, request_arrival);
    }
    let provider_progress = || -> io::Result<()> {
        if let Some(progress) = progress {
            // SAFETY: the trusted provider keeps this request-local callback
            // and context alive until the synchronous broker call returns.
            if unsafe { progress(progress_context) } == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    };
    let mut workspace = if progress.is_some() {
        let mut observed = state.work_generation.load(Ordering::Relaxed);
        loop {
            match state.workspace.try_lock() {
                Ok(workspace) => break workspace,
                Err(TryLockError::Poisoned(_)) => return STATUS_IO_DEVICE_ERROR,
                Err(TryLockError::WouldBlock) => {
                    let generation = state.work_generation.load(Ordering::Relaxed);
                    // Queued callbacks renew only after actual owner progress;
                    // a stalled owner cannot sustain its waiters' deadlines.
                    if generation != observed {
                        if provider_progress().is_err() {
                            return windows_sys::Win32::Foundation::STATUS_CANCELLED;
                        }
                        observed = generation;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
        }
    } else {
        let Ok(workspace) = state.workspace.lock() else {
            return STATUS_IO_DEVICE_ERROR;
        };
        workspace
    };
    state.work_generation.fetch_add(1, Ordering::Relaxed);
    let check = || {
        state.work_generation.fetch_add(1, Ordering::Relaxed);
        provider_progress()
    };
    let status = run_with_check(
        &mut workspace,
        request,
        response,
        dokany_request,
        request_arrival,
        &check,
    )
    .err()
    .unwrap_or(STATUS_SUCCESS);
    if let Some(diagnostics) = &mut workspace.diagnostics {
        diagnostics.observe(request, status, response);
    }
    #[cfg(test)]
    if std::env::var_os("MEXASAFE_WINFSP_TEST_CALLBACKS").is_some() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static OPEN_LOGS: AtomicUsize = AtomicUsize::new(0);
        static EXCLUSIVE_LOGS: AtomicUsize = AtomicUsize::new(0);
        static FAILURE_LOGS: AtomicUsize = AtomicUsize::new(0);
        static READ_LOGS: AtomicUsize = AtomicUsize::new(0);
        static SAVE_LOGS: AtomicUsize = AtomicUsize::new(0);
        let save_trace = std::env::var_os("MEXASAFE_OFFICE_SAVE_TRACE").is_some();
        if (request.operation <= 1 && OPEN_LOGS.fetch_add(1, Ordering::Relaxed) < 24)
            || (request.options & FILE_DISALLOW_EXCLUSIVE != 0
                && EXCLUSIVE_LOGS.fetch_add(1, Ordering::Relaxed) < 8)
            || (matches!(request.operation, 4..=8)
                && SAVE_LOGS.fetch_add(1, Ordering::Relaxed) < 32)
            || (status != STATUS_SUCCESS && FAILURE_LOGS.fetch_add(1, Ordering::Relaxed) < 32)
            || (save_trace
                && request.operation == 3
                && READ_LOGS.fetch_add(1, Ordering::Relaxed) < 24)
            || (save_trace && matches!(request.operation, 0 | 1 | 4..=8 | 11 | 13))
        {
            let origin = if request.pid == 0 {
                "none"
            } else if request.pid == workspace.workspace.peer.winfsp_diagnostic_pid() {
                "worker"
            } else {
                "other"
            };
            let entry = match request
                .path()
                .as_deref()
                .ok()
                .map(|name| name.trim_start_matches('\\'))
            {
                Some("") => "root",
                Some(
                    "Disposable report.docx"
                    | "Disposable workbook.xlsx"
                    | "Sample report.docx"
                    | "Sample workbook.xlsx",
                ) => "office-fixture",
                Some(_) => "other",
                None => "none",
            };
            if save_trace {
                let time = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                eprintln!(
                    "Office save trace time={time} operation={} access={:#010x} share={:#04x} options={:#010x} status={status:#010x} origin={origin} entry={entry} transferred={}",
                    request.operation,
                    request.access,
                    request.share,
                    request.options,
                    response.transferred
                );
            } else {
                eprintln!(
                    "WinFsp operation={} access={:#010x} share={:#04x} options={:#010x} status={status:#010x} origin={origin} entry={entry}",
                    request.operation, request.access, request.share, request.options
                );
            }
        }
    }
    status
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RenameMode {
    Move,
    Replace,
    RetainDestination,
}

impl RenameMode {
    fn decode(options: u32, dokany: bool) -> Result<Self, NTSTATUS> {
        match (options, dokany) {
            (0, _) => Ok(Self::Move),
            (1, _) => Ok(Self::Replace),
            (3, false) => Ok(Self::RetainDestination),
            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }

    fn replaces(self) -> bool {
        self != Self::Move
    }
}

#[cfg(test)]
fn run(
    workspace: &mut WinFspWorkspace,
    request: &Request,
    response: &mut ResultData,
    dokany_request: bool,
    request_arrival: u64,
) -> Result<(), NTSTATUS> {
    run_with_check(
        workspace,
        request,
        response,
        dokany_request,
        request_arrival,
        &|| Ok(()),
    )
}

fn run_with_check(
    workspace: &mut WinFspWorkspace,
    request: &Request,
    response: &mut ResultData,
    dokany_request: bool,
    request_arrival: u64,
    check: &dyn Fn() -> io::Result<()>,
) -> Result<(), NTSTATUS> {
    // Kernel paging uses the admitted file context, including when a Windows
    // service faults its mapping. Stream rights and the live session still apply.
    let paging_data =
        matches!(request.operation, 3 | 4) && request.options == 1 && request.handle != 0;
    // Ordinary handle callbacks still require an admitted requester. Cleanup
    // and close can arrive from the OS after the worker exits.
    if dokany_request && !paging_data && !matches!(request.operation, 0 | 1 | 9 | 11 | 14) {
        workspace
            .workspace
            .peer
            .identify_native_pid(request.pid, request_arrival)
            .map_err(super::Error::Origin)
            .map_err(status)?;
    }
    let rename = (request.operation == 6)
        .then(|| RenameMode::decode(request.options, dokany_request))
        .transpose()?;
    // WinFsp supplies the request token for a replacement rename.
    if !dokany_request && rename.is_some_and(RenameMode::replaces) {
        workspace
            .verify_open(request.origin(request_arrival)?)
            .map_err(status)?;
    }
    if matches!(request.operation, 10 | 14) {
        if request.handle != 0
            && (request.operation == 14 || !collection::is_handle(request.handle))
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let peer = &workspace.workspace.peer;
        let caller = if request.operation == 14 {
            peer.identify_native_pid(request.pid, request_arrival)
        } else {
            peer.live_execution()
        }
        .map_err(super::Error::Origin)
        .map_err(status)?;
        // WinFsp paging uses an existing directory handle and supplies no requester PID.
        let request_pid = if dokany_request { request.pid } else { 0 };
        workspace
            .verify_native_initial_modules(request_pid)
            .map_err(status)?;
        if request.operation == 14 {
            workspace
                .dispatch(caller, super::Request::CheckRoot, check, |_| Ok(()))
                .map_err(status)?;
            return Ok(());
        }
        if !(1..=DIRECTORY_PAGE_ENTRIES).contains(&request.length) || request.buffer.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let offset = usize::try_from(request.offset).map_err(|_| STATUS_INVALID_PARAMETER)?;
        // SAFETY: the C shim supplies a writable, aligned directory page.
        let entries = unsafe {
            slice::from_raw_parts_mut(
                request.buffer.cast::<DirectoryEntry>(),
                request.length as usize,
            )
        };
        if request.handle == 0 {
            return write_root_page(workspace, caller, offset, entries, response);
        }
        return write_collection_page(workspace, caller, request.handle, offset, entries, response);
    }
    if request.operation <= 1 {
        let name = request.path()?;
        let origin = request.origin(request_arrival)?;
        if name == "\\" {
            let caller = workspace.verify_open(origin).map_err(status)?;
            workspace
                .dispatch(caller, super::Request::CheckRoot, check, |_| Ok(()))
                .map_err(status)?;
            return Ok(());
        }
        let open = NativeOpen {
            path: &name,
            desired_access: request.access,
            share_access: request.share,
            disposition: request.options >> 24,
            create_options: winfsp_create_options(request.options, request.share),
            custom_security: false,
        };
        if workspace.workspace.has_directory_namespace()
            && let Some(relative) = relative_workspace_path(&name)
        {
            let caller = workspace.verify_open(origin).map_err(status)?;
            if let Some(entry) = collection::entry(workspace, caller, relative)? {
                let directory = matches!(
                    entry.target,
                    vault_core::storage::manifest::Target::Directory(_)
                );
                if request.operation == 0 {
                    return collection::deliver_metadata(workspace, caller, || {
                        response.directory = u32::from(directory);
                        Ok(())
                    });
                }
                if !directory
                    && open.disposition == FILE_CREATE
                    && open.create_options & FILE_DIRECTORY_FILE != 0
                {
                    open.decode_collection(true).map_err(status)?;
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                let folder_edit = !directory
                    && workspace
                        .workspace
                        .worker
                        .as_ref()
                        .is_some_and(|worker| worker.folder_wide_edit);
                if !folder_edit || open.disposition == FILE_CREATE {
                    let revision_time = collection::open(workspace, caller, open, entry, response)?;
                    request.write_revision_time(revision_time);
                    return Ok(());
                }
                let decoded = open
                    .decode_collection(false)
                    .map_err(|error| record_open_rejection(workspace, request.pid, error))?;
                let staged = workspace
                    .workspace
                    .workspace
                    .as_ref()
                    .and_then(|workspace| workspace.edit.as_ref())
                    .is_some_and(|edit| edit.stream_id(relative).is_ok());
                // Keep the selected document's existing delivery acknowledgement.
                let selected = matches!(entry.target,
                    vault_core::storage::manifest::Target::File { object, .. }
                    if object == workspace.workspace.target().resource);
                let snapshot_read = decoded.can_open_existing_entry_read_only() && !selected;
                if !staged && (decoded.is_metadata_only_open() || snapshot_read) {
                    let revision_time = collection::open(workspace, caller, open, entry, response)?;
                    request.write_revision_time(revision_time);
                    return Ok(());
                }
                workspace
                    .workspace
                    .stage_folder_file(&workspace.authority, caller, relative, &entry)
                    .map_err(status)?;
                collection::promote_readers(workspace, caller, relative, &entry.target)?;
            } else if request.operation == 0 {
                collection::require_parent_directory(workspace, caller, relative)?;
            } else if open.create_options & FILE_DIRECTORY_FILE != 0 {
                return collection::create_directory(workspace, caller, open, response, check);
            }
        }
        if request.operation == 0 {
            let name = if workspace.workspace.has_directory_namespace() {
                relative_workspace_path(&name)
            } else {
                root_workspace_file(&name)
            }
            .ok_or(STATUS_INVALID_PARAMETER)?;
            let key = workspace_stream_key(name);
            let mut found = false;
            workspace
                .lookup(origin, check, |data| {
                    if let Data::Root(entries) = data {
                        found = entries
                            .iter()
                            .any(|entry| workspace_stream_key(entry.name) == key);
                    }
                    Ok(())
                })
                .map_err(status)?;
            return found.then_some(()).ok_or(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        let (file, outcome) = workspace
            .open(origin, open, check)
            .map_err(|error| record_open_rejection(workspace, request.pid, error))?;
        if let Err(error) = inspect_with_revision_time(workspace, &file, request, response) {
            #[cfg(test)]
            if let Some(diagnostics) = &mut workspace.diagnostics
                && request.pid == diagnostics.pid
                && diagnostics.app_open_detail.is_none()
            {
                diagnostics.app_open_detail = Some(format!("inspect: {error:#010x}"));
            }
            let _ = workspace.close(file);
            return Err(error);
        }
        response.transferred = u32::from(matches!(outcome, super::super::OpenResult::Created));
        return Ok(());
    }

    if let Some((file, id)) =
        collection::promoted_context(workspace, request.handle, request.operation == 9)
    {
        let redirected = Request {
            handle: file.number,
            ..*request
        };
        let outcome = run_with_check(
            workspace,
            &redirected,
            response,
            dokany_request,
            request_arrival,
            check,
        );
        response.handle = request.handle;
        response.id = id;
        return outcome;
    }
    if collection::is_handle(request.handle) {
        if matches!(request.operation, 9 | 11) {
            return collection::release(
                workspace,
                request.handle,
                request.operation == 9,
                request.operation == 11 && request.options == 1,
            );
        }
        if request.operation == 7 && dokany_request && request.options > 1 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let caller = workspace
            .workspace
            .peer
            .live_execution()
            .map_err(super::Error::Origin)
            .map_err(status)?;
        return collection::operate(workspace, caller, request, response);
    }
    if request.handle == 0 {
        if matches!(request.operation, 2 | 9 | 11) {
            return Ok(());
        }
        return Err(STATUS_ACCESS_DENIED);
    }
    let namespace = workspace
        .workspace
        .workspace
        .as_ref()
        .ok_or(STATUS_ACCESS_DENIED)?
        .namespace;
    let file = OpenFile(FileHandle {
        namespace,
        number: request.handle,
    });
    match request.operation {
        2 => inspect_with_revision_time(workspace, &file, request, response),
        3 => {
            if request.length == 0 {
                return Ok(());
            }
            if request.buffer.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // SAFETY: the provider supplies exclusive writable storage for this callback.
            let storage = unsafe {
                slice::from_raw_parts_mut(
                    request.buffer.cast::<MaybeUninit<u8>>(),
                    request.length as usize,
                )
            };
            let mut initialized = 0;
            workspace
                .file(
                    &file,
                    FileRequest::Read {
                        offset: request.offset,
                        buffer: ProviderReadBuffer {
                            storage,
                            initialized: &mut initialized,
                        },
                    },
                    check,
                    |data| {
                        let Data::Bytes(bytes) = data else {
                            return Err(std::io::ErrorKind::InvalidData.into());
                        };
                        response.transferred = bytes.len() as u32;
                        Ok(())
                    },
                )
                .map(|_| ())
                .map_err(|error| {
                    storage[..initialized].fill(MaybeUninit::new(0));
                    response.transferred = 0;
                    match &error {
                        super::Error::Workspace(super::OpenError::Delivery(io_error))
                            if io_error.kind() == std::io::ErrorKind::UnexpectedEof =>
                        {
                            STATUS_END_OF_FILE
                        }
                        _ => status(error),
                    }
                })
        }
        4 => {
            inspect(workspace, &file, response)?;
            let mut length = request.length;
            if request.options != 0 {
                // Bounded by the u32 request length, so the narrowing is exact.
                length =
                    u64::from(length).min(response.length.saturating_sub(request.offset)) as u32;
            }
            if length == 0 {
                return Ok(());
            }
            if request.buffer.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // SAFETY: WinFsp supplies a readable transfer buffer for the write callback.
            let bytes = unsafe { slice::from_raw_parts(request.buffer, length as usize) };
            workspace
                .file(
                    &file,
                    FileRequest::Write {
                        offset: request.offset as i64,
                        bytes,
                    },
                    check,
                    |_| Ok(()),
                )
                .map_err(status)?;
            inspect(workspace, &file, response)?;
            response.transferred = length;
            Ok(())
        }
        5 => {
            // The stream capacity check below applies the per-file bound.
            let length = request.offset;
            if length > MAX_NAMED_WORKSPACE_STREAM_BYTES {
                return Err(STATUS_FILE_TOO_LARGE);
            }
            if request.options != 0 {
                inspect(workspace, &file, response)?;
                if length >= response.length {
                    // The workspace already reserves capacity per stream.
                    // Validate that reservation without changing the file length.
                    return workspace
                        .file(
                            &file,
                            FileRequest::CheckAllocation { length },
                            check,
                            |_| Ok(()),
                        )
                        .map(|_| ())
                        .map_err(status);
                }
            }
            workspace
                .file(&file, FileRequest::Resize { length }, check, |_| Ok(()))
                .map_err(status)?;
            inspect(workspace, &file, response)
        }
        6 => {
            let rename = rename.ok_or(STATUS_INVALID_PARAMETER)?;
            let destination = request.path()?;
            let directory_namespace = workspace.workspace.has_directory_namespace();
            let destination = if directory_namespace {
                relative_workspace_path(&destination)
            } else {
                root_workspace_file(&destination)
            }
            .ok_or(STATUS_INVALID_PARAMETER)?;
            if directory_namespace {
                let caller = workspace
                    .workspace
                    .peer
                    .live_execution()
                    .map_err(super::Error::Origin)
                    .map_err(status)?;
                workspace
                    .workspace
                    .collection_parent(&workspace.authority, caller, destination)
                    .map_err(status)?;
                let retained = collection::prepare_rename_destination(
                    workspace,
                    caller,
                    file.0,
                    destination,
                    rename,
                )?;
                if let Some(expected_target) = retained {
                    return workspace
                        .dispatch(
                            caller,
                            super::Request::Mutate(
                                super::super::Mutation::ReplaceRetainingTarget {
                                    handle: file.0,
                                    destination,
                                    expected_target,
                                },
                            ),
                            check,
                            |_| Ok(()),
                        )
                        .map(|_| ())
                        .map_err(status);
                }
            } else if rename == RenameMode::RetainDestination {
                return Err(STATUS_NOT_SUPPORTED);
            }
            workspace
                .file(
                    &file,
                    FileRequest::Rename {
                        destination,
                        replace_existing: rename.replaces(),
                    },
                    check,
                    |_| Ok(()),
                )
                .map(|_| ())
                .map_err(status)
        }
        7 if request.options == 3 && !dokany_request => {
            if workspace
                .workspace
                .worker
                .as_ref()
                .is_none_or(|worker| worker.collection_workspace_root.is_none())
            {
                return Err(STATUS_NOT_SUPPORTED);
            }
            let caller = workspace
                .workspace
                .peer
                .live_execution()
                .map_err(super::Error::Origin)
                .map_err(status)?;
            workspace
                .dispatch(
                    caller,
                    super::Request::Mutate(super::super::Mutation::SetPosixDelete {
                        handle: file.0,
                    }),
                    check,
                    |_| Ok(()),
                )
                .map(|_| ())
                .map_err(status)
        }
        7 if request.options > 1 => Err(STATUS_NOT_SUPPORTED),
        7 => workspace
            .file(
                &file,
                FileRequest::SetDelete {
                    delete: request.options != 0,
                },
                check,
                |_| Ok(()),
            )
            .map(|_| ())
            .map_err(status),
        8 => {
            workspace
                .file(&file, FileRequest::Flush, check, |_| Ok(()))
                .map_err(status)?;
            inspect(workspace, &file, response)
        }
        9 => workspace.close(file).map_err(status),
        11 => workspace
            .workspace
            .workspace()
            .and_then(|workspace| {
                workspace
                    .cleanup_file(file.0, !dokany_request && request.options == 1)
                    .map_err(super::Error::Workspace)
            })
            .map_err(status),
        12 => inspect(workspace, &file, response),
        13 => {
            let caller = workspace
                .workspace
                .peer
                .live_execution()
                .map_err(super::Error::Origin)
                .map_err(status)?;
            workspace
                .authorize_descriptor_preservation(caller)
                .map_err(status)?;
            inspect(workspace, &file, response)
        }
        15 => {
            let caller = workspace
                .workspace
                .peer
                .live_execution()
                .map_err(super::Error::Origin)
                .map_err(status)?;
            let Some(time) = LastWriteTime::from_ticks(request.offset) else {
                workspace
                    .dispatch(caller, super::Request::CheckRoot, check, |_| Ok(()))
                    .map_err(status)?;
                return Err(STATUS_NOT_SUPPORTED);
            };
            workspace
                .dispatch(
                    caller,
                    super::Request::Mutate(super::super::Mutation::SetLastWriteTime {
                        handle: file.0,
                        time,
                    }),
                    check,
                    |_| Ok(()),
                )
                .map_err(status)?;
            inspect_with_revision_time(workspace, &file, request, response)
        }
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

fn write_root_page(
    workspace: &mut WinFspWorkspace,
    caller: super::super::ExecutionIdentity,
    offset: usize,
    output: &mut [DirectoryEntry],
    response: &mut ResultData,
) -> Result<(), NTSTATUS> {
    response.transferred = 0;
    let collection = collection::entries(workspace, caller, "")?;
    let companions = collection_rows(&mut workspace.collection_files, &collection)?;
    let working_times = working_file_times(workspace);
    let working_indexes = working_file_indexes(workspace)?;
    let primary_time = if offset == 0 {
        primary_file_time(workspace, caller)?
    } else {
        None
    };
    let (request, skip) = if collection.is_empty() {
        (
            super::Request::ListRootPage {
                offset,
                limit: output.len(),
            },
            0,
        )
    } else {
        (super::Request::ListRoot, offset)
    };
    workspace
        .dispatch(caller, request, &|| Ok(()), |data| {
            let Data::Root(files) = data else {
                return Err(std::io::ErrorKind::InvalidData.into());
            };
            write_page(
                working_rows(files, "", &working_times, &working_indexes, primary_time)
                    .chain(companions)
                    .skip(skip),
                output,
                response,
            )
        })
        .map(|_| ())
        .map_err(status)
}

fn write_collection_page(
    workspace: &mut WinFspWorkspace,
    caller: super::super::ExecutionIdentity,
    handle: u64,
    offset: usize,
    output: &mut [DirectoryEntry],
    response: &mut ResultData,
) -> Result<(), NTSTATUS> {
    let directory =
        zeroize::Zeroizing::new(workspace.collection_files.directory(handle)?.to_owned());
    if collection::directory_is_deleted(workspace, handle) {
        return collection::deliver_metadata(workspace, caller, || {
            response.transferred = 0;
            Ok(())
        });
    }
    let entries = collection::entries(workspace, caller, &directory)?;
    let rows = collection_rows(&mut workspace.collection_files, &entries)?;
    if workspace.workspace.workspace.is_some() {
        let working_times = working_file_times(workspace);
        let working_indexes = working_file_indexes(workspace)?;
        return workspace
            .dispatch(caller, super::Request::ListRoot, &|| Ok(()), |data| {
                let Data::Root(files) = data else {
                    return Err(std::io::ErrorKind::InvalidData.into());
                };
                write_page(
                    working_rows(files, &directory, &working_times, &working_indexes, None)
                        .chain(rows)
                        .skip(offset),
                    output,
                    response,
                )
            })
            .map(|_| ())
            .map_err(status);
    }
    collection::deliver_metadata(workspace, caller, || {
        write_page(rows.into_iter().skip(offset), output, response)
            .map_err(|_| STATUS_INVALID_PARAMETER)
    })
}

struct DirectoryRow<'a> {
    id: u32,
    directory: u32,
    length: u64,
    revision_time: u64,
    name: &'a str,
}

fn working_rows<'a>(
    files: &'a [StreamInfo<'a>],
    directory: &'a str,
    working_times: &'a [(StreamId, u64)],
    working_indexes: &'a BTreeMap<StreamId, u32>,
    primary_time: Option<(Option<StreamId>, u64)>,
) -> impl Iterator<Item = DirectoryRow<'a>> {
    let directory = zeroize::Zeroizing::new(directory.to_uppercase());
    files.iter().filter_map(move |file| {
        let (parent, name) = file.name.rsplit_once('\\').unwrap_or(("", file.name));
        (parent
            .chars()
            .flat_map(char::to_uppercase)
            .eq(directory.chars()))
        .then_some(DirectoryRow {
            id: working_indexes
                .get(&file.id)
                .copied()
                .unwrap_or_else(|| u32::from_le_bytes(file.id.to_le_bytes())),
            directory: 0,
            length: file.length,
            revision_time: working_times
                .iter()
                .find_map(|&(id, time)| (id == file.id).then_some(time))
                .or_else(|| {
                    primary_time
                        .and_then(|(id, time)| id.is_none_or(|id| id == file.id).then_some(time))
                })
                .unwrap_or_default(),
            name,
        })
    })
}

fn collection_rows<'a>(
    files: &mut CollectionFiles,
    entries: &'a [vault_core::storage::manifest::Entry],
) -> Result<Vec<DirectoryRow<'a>>, NTSTATUS> {
    entries
        .iter()
        .map(|entry| {
            let id = files.index(&entry.target)?;
            let (directory, length, revision_time) = match entry.target {
                Target::File {
                    length,
                    created_at,
                    last_write_time,
                    ..
                } => (0, length, file_time(created_at, last_write_time)),
                Target::Directory(_) => (1, 0, 0),
            };
            Ok(DirectoryRow {
                id,
                directory,
                length,
                revision_time,
                name: entry.name.as_str(),
            })
        })
        .collect()
}

fn write_page<'a>(
    rows: impl Iterator<Item = DirectoryRow<'a>>,
    output: &mut [DirectoryEntry],
    response: &mut ResultData,
) -> std::io::Result<()> {
    response.transferred = 0;
    for (row, entry) in rows.zip(output) {
        entry.id = row.id;
        entry.directory = row.directory;
        entry.length = row.length;
        entry.revision_time = row.revision_time;
        entry.name.fill(0);
        for (index, codepoint) in row.name.encode_utf16().enumerate() {
            *entry
                .name
                .get_mut(..255)
                .and_then(|name| name.get_mut(index))
                .ok_or(std::io::ErrorKind::InvalidData)? = codepoint;
        }
        response.transferred += 1;
    }
    Ok(())
}

fn winfsp_create_options(options: u32, share: u32) -> u32 {
    // The workspace has no remote storage. WinFsp handles unbuffered I/O
    // and this mount already disables the Windows file cache for every open.
    let mut options = options & 0xff_ffff & !(FILE_OPEN_NO_RECALL | FILE_NO_INTERMEDIATE_BUFFERING);
    // Disallow-exclusive adds a check only when read sharing is absent.
    if share & FILE_SHARE_READ != 0 {
        options &= !FILE_DISALLOW_EXCLUSIVE;
    }
    options
}

use super::super::frames::status;

fn record_open_rejection(workspace: &mut WinFspWorkspace, pid: u32, error: Error) -> NTSTATUS {
    let Some(diagnostics) = workspace
        .diagnostics
        .as_mut()
        .filter(|diagnostics| pid == diagnostics.pid)
    else {
        return status(error);
    };
    if diagnostics.app_open_failure.is_none()
        && let Error::InvalidNativeOpen(reason) = &error
    {
        diagnostics.invalid_open_reason = Some(*reason);
    }
    #[cfg(test)]
    if diagnostics.app_open_detail.is_none() {
        diagnostics.app_open_detail = Some(format!("{error:?}"));
    }
    status(error)
}

fn file_time(created_at: Option<NonZeroU64>, last_write_time: Option<LastWriteTime>) -> u64 {
    last_write_time.map_or_else(|| revision_file_time(created_at), LastWriteTime::ticks)
}

fn working_file_times(workspace: &WinFspWorkspace) -> Vec<(StreamId, u64)> {
    workspace
        .workspace
        .workspace
        .as_ref()
        .and_then(|workspace| workspace.collection_edits.as_ref())
        .map(|edits| edits.working_times().collect())
        .unwrap_or_default()
}

#[cfg(test)]
#[test]
fn revision_file_time_preserves_authenticated_seconds_and_unknown_dates() {
    assert_eq!(
        revision_file_time(NonZeroU64::new(1)),
        116_444_736_010_000_000
    );
    assert_eq!(revision_file_time(None), 0);
    assert_eq!(revision_file_time(NonZeroU64::new(u64::MAX)), 0);
}

fn inspect_with_revision_time(
    workspace: &mut WinFspWorkspace,
    file: &OpenFile,
    request: &Request,
    response: &mut ResultData,
) -> Result<(), NTSTATUS> {
    let stream = inspect_stream(workspace, file, response)?;
    if !request.requests_revision_time() {
        return Ok(());
    }
    let local = workspace.workspace.workspace.as_ref();
    if let Some(time) = local
        .and_then(|workspace| workspace.collection_edits.as_ref())
        .and_then(|edits| {
            edits
                .working_times()
                .find_map(|(id, time)| (id == stream).then_some(time))
        })
    {
        request.write_revision_time(time);
        return Ok(());
    }
    if local
        .and_then(|workspace| workspace.edit.as_ref())
        .and_then(|edit| edit.primary_stream_id())
        != Some(stream)
    {
        return Ok(());
    }
    let caller = workspace
        .workspace
        .peer
        .live_execution()
        .map_err(super::Error::Origin)
        .map_err(status)?;
    if let Some((Some(id), time)) = primary_file_time(workspace, caller)?
        && id == stream
    {
        request.write_revision_time(time);
    }
    Ok(())
}

fn primary_file_time(
    workspace: &WinFspWorkspace,
    caller: super::super::ExecutionIdentity,
) -> Result<Option<(Option<StreamId>, u64)>, NTSTATUS> {
    use crate::documents::DocumentError;

    let local = &workspace.workspace;
    let Some(worker) = &local.worker else {
        return Ok(None);
    };
    let (id, version) = if let Some(edit) = local
        .workspace
        .as_ref()
        .and_then(|workspace| workspace.edit.as_ref())
    {
        let Some(id) = edit.primary_stream_id() else {
            return Ok(None);
        };
        (Some(id), edit.binding().1)
    } else {
        (None, local.version)
    };
    match worker.versioned_adapter_entry(&workspace.authority, caller, version) {
        Ok(entry) => Ok(match entry.target {
            Target::File {
                created_at,
                last_write_time,
                ..
            } => Some((id, file_time(created_at, last_write_time))),
            Target::Directory(_) => None,
        }),
        Err(DocumentError::StaleVersion | DocumentError::MissingDocument) => Ok(None),
        Err(error) => {
            error.revoke_on_integrity_failure(&workspace.authority, worker.target());
            Err(status(super::Error::Workspace(super::OpenError::Document(
                error,
            ))))
        }
    }
}

fn inspect(
    workspace: &mut WinFspWorkspace,
    file: &OpenFile,
    response: &mut ResultData,
) -> Result<(), NTSTATUS> {
    inspect_stream(workspace, file, response).map(|_| ())
}

fn inspect_stream(
    workspace: &mut WinFspWorkspace,
    file: &OpenFile,
    response: &mut ResultData,
) -> Result<StreamId, NTSTATUS> {
    let mut stream = None;
    workspace
        .file(file, FileRequest::Inspect, &|| Ok(()), |data| {
            let Data::FileState(StreamInfo { id, length, .. }, _) = data else {
                return Err(std::io::ErrorKind::InvalidData.into());
            };
            response.handle = file.0.number;
            stream = Some(id);
            response.length = length;
            Ok(())
        })
        .map_err(status)?;
    let stream = stream.ok_or(STATUS_IO_DEVICE_ERROR)?;
    let resource = workspace
        .workspace
        .workspace
        .as_ref()
        .and_then(|workspace| workspace.collection_edits.as_ref())
        .and_then(|edits| edits.staged_file_resources().get(&stream))
        .copied();
    response.id = match resource {
        Some(resource) => workspace.collection_files.file_index(resource)?,
        None => u32::from_le_bytes(stream.to_le_bytes()),
    };
    Ok(stream)
}

fn working_file_indexes(
    workspace: &mut WinFspWorkspace,
) -> Result<BTreeMap<StreamId, u32>, NTSTATUS> {
    let Some(edits) = workspace
        .workspace
        .workspace
        .as_ref()
        .and_then(|workspace| workspace.collection_edits.as_ref())
    else {
        return Ok(BTreeMap::new());
    };
    edits
        .staged_file_resources()
        .iter()
        .map(|(&stream, &resource)| Ok((stream, workspace.collection_files.file_index(resource)?)))
        .collect()
}

impl Request {
    fn requests_revision_time(&self) -> bool {
        matches!(self.operation, 1 | 2 | 15)
            && self.length as usize == size_of::<u64>()
            && !self.buffer.is_null()
    }

    fn write_revision_time(&self, time: u64) {
        if self.requests_revision_time() {
            // SAFETY: The native reply supplies a writable UINT64 for this optional output.
            unsafe { self.buffer.cast::<u64>().write_unaligned(time) };
        }
    }

    fn origin(&self, request_arrival: u64) -> Result<OpenOrigin<'_>, NTSTATUS> {
        if self.pid == 0 || self.token.is_null() || self.token == INVALID_HANDLE_VALUE {
            return Err(STATUS_ACCESS_DENIED);
        }
        // SAFETY: The native provider retains the effective token for this callback.
        let token = unsafe { BorrowedHandle::borrow_raw(self.token) };
        Ok(OpenOrigin {
            pid: self.pid,
            effective_token: token,
            request_arrival,
        })
    }

    fn path(&self) -> Result<String, NTSTATUS> {
        if self.name.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        for length in 0..=MAX_WORKSPACE_PATH_UNITS {
            // SAFETY: WinFsp passes a live, null-terminated UTF-16 path.
            if unsafe { *self.name.add(length) } == 0 {
                // SAFETY: the terminator scan established this readable prefix.
                return String::from_utf16(unsafe { slice::from_raw_parts(self.name, length) })
                    .map_err(|_| STATUS_INVALID_PARAMETER);
            }
        }
        Err(STATUS_INVALID_PARAMETER)
    }
}

#[cfg(test)]
mod tests;
