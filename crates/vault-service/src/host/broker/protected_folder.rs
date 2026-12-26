//! Installed broker intake for the direct protected-folder runtime.

use std::{
    collections::{BTreeMap, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use vault_protocol::{
    Operation, SessionId, VaultId,
    broker::{
        FolderOpen, MigratedFolderOpen, OpenReceipt, OpenState, Refusal, protected_session::State,
    },
};

use crate::{
    auth::ledger::windows_key,
    coordinator::{self, ApprovalIntent, AuthenticationAttempt, Coordinator},
    documents::{
        DocumentError,
        endpoint::workspace::protected_folder_admission::ProgramAdmission,
        folder::SessionFolder,
        migration::StageError,
        protected_folder::{ConversionError, protect_windows_folder},
    },
    ipc::windows::{ImportSourceError, LaunchIdentity},
    sessions::{ExecutionIdentity, PresenceProfile, RevokeReason},
};

use super::{
    APPROVAL_MS, ApprovalRequest, Broker, Configuration, InteractiveSession, Job, PreparedWorker,
    QUEUE_CAPACITY, Runtime, WorkerError,
    provider::{FolderApprovalError, protected_programs::ProtectedProgramReview},
    revoke,
};

pub(super) struct Unlock {
    pub(super) attempt: AuthenticationAttempt,
    intent: ApprovalIntent,
    deadline: u64,
    launch: LaunchIdentity,
    review: ProtectedProgramReview,
}

pub(super) struct Approved {
    folder: SessionFolder,
    programs: ProgramAdmission,
    launch: LaunchIdentity,
    interactive: InteractiveSession,
    path: PathBuf,
    ledger_directory: PathBuf,
}

#[derive(Default)]
pub(super) struct Opens(BTreeMap<SessionId, FolderSession>);

struct FolderSession {
    id: OpenReceipt,
    owner: ExecutionIdentity,
    vault: VaultId,
    collection: [u8; 16],
    /// A lock began, and the folder is sealing its last files.
    locking: bool,
}

pub(super) enum IntakeError {
    Refused(Refusal),
    StillLocking,
}

impl From<Refusal> for IntakeError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl IntakeError {
    pub(super) fn refusal(self) -> Refusal {
        match self {
            Self::Refused(refusal) => refusal,
            Self::StillLocking => Refusal::Unavailable,
        }
    }
}

impl Opens {
    pub(super) fn lock(&mut self, saving: &[SessionId]) {
        for id in saving {
            if let Some(entry) = self.0.get_mut(id) {
                entry.locking = true;
            }
        }
    }

    pub(super) fn reap(&mut self, authority: &Coordinator, in_flight: Option<SessionId>) {
        self.0
            .retain(|&id, _| in_flight == Some(id) || authority.tracks_session(id).unwrap_or(true));
    }

    pub(super) fn owns(&self, receipt: OpenReceipt, caller: ExecutionIdentity) -> bool {
        self.0
            .get(&receipt.session)
            .is_some_and(|entry| entry.id == receipt && entry.owner.same_sign_in(caller))
    }

    pub(super) fn state(
        &self,
        runtime: &Runtime,
        vault: VaultId,
        caller: ExecutionIdentity,
    ) -> Result<State, Refusal> {
        let mut state = State::Locked;
        let authority = runtime.shared_authority();
        for entry in self
            .0
            .values()
            .filter(|entry| entry.vault == vault && entry.owner.same_sign_in(caller))
        {
            // A finished teardown waits here only for the next reap.
            if !authority
                .tracks_session(entry.id.session)
                .map_err(|_| Refusal::Unavailable)?
            {
                continue;
            }
            if entry.locking {
                state = more_urgent(state, State::Locking);
                continue;
            }
            let observed = runtime
                .open_state(entry.id.session)
                .map_err(|_| Refusal::Unavailable)?;
            if mounted_state(observed)
                && let Some((mount, _)) = runtime.live_protected_mount(entry.id.session)
            {
                let collection = entry.collection;
                let seen = if mount.recent_bulk_change() {
                    State::BulkChange { collection }
                } else if mount.unsaved_changes() {
                    State::Unsaved { collection }
                } else if let Some(blocked) = mount.recently_blocked() {
                    State::Blocked {
                        collection,
                        program: blocked.program,
                        updated: blocked.updated,
                    }
                } else if mount.low_capacity(caller) {
                    State::LowCapacity { collection }
                } else {
                    // The receipt stays with the process that unlocked.
                    State::Unlocked { collection }
                };
                state = more_urgent(state, seen);
                continue;
            }
            let seen = if opening_state(observed) {
                State::Unlocking
            } else {
                State::Locking
            };
            state = more_urgent(state, seen);
        }
        Ok(state)
    }
}

/// Several folders can be open, but the reply carries one state. An open folder
/// outranks one that is opening or closing. Possible ransomware outranks advice
/// to keep a folder open.
fn more_urgent(known: State, seen: State) -> State {
    let urgency = |state| match state {
        State::Locked => 0,
        State::Unlocking => 1,
        State::Locking => 2,
        State::Unlocked { .. } => 3,
        State::LowCapacity { .. } => 4,
        State::Blocked { .. } => 5,
        State::Unsaved { .. } => 6,
        State::BulkChange { .. } => 7,
    };
    if urgency(seen) > urgency(known) {
        seen
    } else {
        known
    }
}

#[cfg(test)]
#[test]
fn a_warning_from_any_open_folder_is_reported() {
    let [first, second] = [[1; 16], [2; 16]];
    let open = State::Unlocked { collection: first };
    let burst = State::BulkChange { collection: second };
    let unsaved = State::Unsaved { collection: first };
    assert_eq!(more_urgent(open, burst), burst);
    assert_eq!(more_urgent(burst, open), burst);
    assert_eq!(more_urgent(unsaved, burst), burst);
    assert_eq!(more_urgent(State::Locking, open), open);
    assert_eq!(
        more_urgent(open, State::Unlocked { collection: second }),
        open
    );
}

fn mounted_state(state: OpenState) -> bool {
    matches!(
        state,
        OpenState::Active
            | OpenState::Reverifying
            | OpenState::SavePaused
            | OpenState::SaveBlockedByProtection
            | OpenState::SaveBusy
    )
}

fn opening_state(state: OpenState) -> bool {
    matches!(state, OpenState::Pending | OpenState::ConnectingApplication)
}

pub(super) fn register_default(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    opens: &mut Opens,
    request: FolderOpen<'_>,
    launch: &LaunchIdentity,
) -> Result<SessionId, Refusal> {
    let vault = settings
        .folder
        .as_ref()
        .and_then(|provider| provider.catalog.vaults.get(&request.vault))
        .ok_or(Refusal::Denied)?;
    let mut choices = settings
        .protected_mount_paths
        .keys()
        .filter(|(id, collection)| {
            *id == request.vault
                && vault
                    .first_imports
                    .get(collection)
                    .is_some_and(|folder| folder.operator == launch.execution().principal)
        });
    let &(_, collection) = choices.next().ok_or(Refusal::Denied)?;
    if choices.next().is_some() {
        return Err(Refusal::Denied);
    }
    register(
        authority,
        settings,
        queue,
        opens,
        MigratedFolderOpen {
            id: request.id,
            vault: request.vault,
            collection,
            profile: request.profile,
            anchor: None,
        },
        launch,
    )
    .map_err(IntakeError::refusal)
}

pub(super) fn register(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    opens: &mut Opens,
    request: MigratedFolderOpen,
    launch: &LaunchIdentity,
) -> Result<SessionId, IntakeError> {
    let path = settings
        .protected_mount_paths
        .get(&(request.vault, request.collection))
        .ok_or(Refusal::Denied)?
        .clone();
    let launch = launch
        .for_profile(settings.intake_profile)
        .map_err(|_| Refusal::Unavailable)?;
    let execution = launch.execution();
    let enrollment = settings
        .enrollments
        .get(&(execution.principal, request.vault))
        .filter(|enrollment| enrollment.presence == PresenceProfile::ConnectionMonitored)
        .ok_or(Refusal::Denied)?;
    let catalog = &settings.folder.as_ref().ok_or(Refusal::Denied)?.catalog;
    // The protected assignment pins the original enrollment. The service resolves
    // its live descendant at startup or after authenticated replacement.
    let root = catalog
        .local_enrollment_roots
        .get(&(execution.principal, request.vault))
        .ok_or(Refusal::Denied)?;
    let folder = catalog
        .vaults
        .get(&request.vault)
        .and_then(|vault| vault.first_imports.get(&request.collection))
        .filter(|folder| folder.operator == execution.principal && folder.credential == *root)
        .filter(|folder| {
            request
                .anchor
                .is_none_or(|anchor| anchor == folder.resource)
        })
        .ok_or(Refusal::Denied)?;
    for open in opens.0.values() {
        let same_folder = open.vault == request.vault && open.collection == request.collection;
        // A session the coordinator already removed has finished locking.
        if (same_folder || open.owner.same_sign_in(execution))
            && authority
                .tracks_session(open.id.session)
                .map_err(|_| Refusal::Unavailable)?
        {
            let state = authority
                .observed_open_state(open.id.session)
                .map_err(|_| Refusal::Unavailable)?;
            if open.locking || (!opening_state(state) && !mounted_state(state)) {
                return Err(IntakeError::StillLocking);
            }
            if same_folder {
                return Err(Refusal::Unavailable.into());
            }
        }
    }
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable.into());
    }
    let paths = settings
        .folder
        .as_ref()
        .and_then(|provider| provider.catalog.vaults.get(&request.vault))
        .ok_or(Refusal::Denied)?;
    require_no_pending_release(&paths.ledger_directory, folder.collection, None)?;
    let convert = source_exists(&launch, &path).map_err(|_| Refusal::Denied)?;
    let review = ProtectedProgramReview::new(settings.protected_programs.clone(), path, convert)
        .ok_or(Refusal::Denied)?;
    let intent = ApprovalIntent {
        execution,
        vault: request.vault,
        resources: vec![folder.resource],
        operations: vec![Operation::BrowseMetadata],
        credential: enrollment.credential,
        presence_profile: enrollment.presence,
        expires_at: u64::MAX,
    };
    let deadline = authority.now().saturating_add(APPROVAL_MS);
    let attempt = authority
        .begin_protected_folder_authentication(deadline, intent.clone(), review.digest)
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    queue.push_back(Job::ProtectedFolder(Box::new(Unlock {
        attempt,
        intent,
        deadline,
        launch,
        review,
    })));
    opens.0.insert(
        attempt.session,
        FolderSession {
            id: OpenReceipt {
                request: request.id,
                session: attempt.session,
            },
            owner: execution,
            vault: request.vault,
            collection: request.collection,
            locking: false,
        },
    );
    Ok(attempt.session)
}

fn require_no_pending_release(
    ledger_directory: &Path,
    collection: vault_core::storage::envelope::CollectionIdentity,
    _session: Option<SessionId>,
) -> Result<(), Refusal> {
    #[cfg(test)]
    let trace = |stage: &str| {
        if let Some(session) = _session {
            super::super::audit_events::record_milestone_3_mount_stage(session, stage);
        }
    };
    let owner = crate::ipc::windows::service_user_sid().map_err(|_| {
        #[cfg(test)]
        trace("folder-release-check-service-identity");
        Refusal::Unavailable
    })?;
    let _directory = crate::windows_security::pin_service_directory(ledger_directory, &owner)
        .map_err(|_error| {
            #[cfg(test)]
            trace(&format!(
                "folder-release-check-directory win32={:?}",
                _error.raw_os_error(),
            ));
            Refusal::Unavailable
        })?;
    let ledger = windows_key::open(ledger_directory, collection.vault).map_err(|_error| {
        #[cfg(test)]
        match _error {
            windows_key::Error::Ledger(ref error) => trace(&format!(
                "folder-release-check-ledger-open sqlite={:?}",
                release_check_sqlite_code(error),
            )),
            windows_key::Error::Io(ref error) => trace(&format!(
                "folder-release-check-ledger-open win32={:?}",
                error.raw_os_error(),
            )),
            _ => trace("folder-release-check-ledger-open-other"),
        }
        Refusal::Unavailable
    })?;
    match ledger.protected_release(collection).map_err(|_error| {
        #[cfg(test)]
        trace(&format!(
            "folder-release-check-ledger-read sqlite={:?}",
            release_check_sqlite_code(&_error),
        ));
        Refusal::Unavailable
    })? {
        Some(_) => {
            #[cfg(test)]
            trace("folder-release-check-pending-receipt");
            Err(Refusal::Unavailable)
        }
        None => Ok(()),
    }
}

#[cfg(test)]
fn release_check_sqlite_code(error: &crate::auth::ledger::Error) -> Option<i32> {
    if let crate::auth::ledger::Error::Sqlite(error) = error {
        error.sqlite_error().map(|code| code.extended_code)
    } else {
        None
    }
}

impl Broker {
    pub(super) fn start_protected_folder(
        &mut self,
        runtime: &Runtime,
        unlock: Unlock,
    ) -> io::Result<()> {
        let authority = runtime.shared_authority();
        let session = unlock.attempt.session;
        let execution = unlock.launch.execution();
        if !self.ready_for_approval(&authority, session, execution, &unlock.intent)? {
            return Ok(());
        }
        let Some(provider) = self.configuration.folder.as_ref().map(Arc::clone) else {
            return revoke(&authority, session, RevokeReason::VerificationFailed);
        };
        let vault = unlock.intent.vault;
        let managed = self
            .configuration
            .managed_directory_reviews
            .contains_key(&vault)
            || self
                .configuration
                .managed_audit_bindings
                .contains_key(&vault);
        let task = thread::Builder::new()
            .name("mexasafe-protected-folder-approval".into())
            .spawn(move || {
                let interactive = InteractiveSession::observe_operator(&unlock.launch)?;
                let path = unlock.review.path.clone();
                let convert = unlock.review.convert;
                let source = source_exists(&unlock.launch, &path);
                if source.as_ref().ok().copied() != Some(convert) {
                    #[cfg(test)]
                    super::super::audit_events::record_milestone_3_mount_stage(
                        session,
                        &format!(
                            "folder-source-check expected_present={convert} observed_present={:?} win32={:?}",
                            source.as_ref().ok(),
                            source.as_ref().err().and_then(io::Error::raw_os_error),
                        ),
                    );
                    return Err(RevokeReason::WorkspaceUnavailable);
                }
                let cancellation = authority
                    .watch_approval(unlock.attempt, execution)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let request = ApprovalRequest {
                    attempt: unlock.attempt,
                    deadline: unlock.deadline,
                    intent: unlock.intent,
                    cancellation,
                    workspace_name: None,
                    resume_checkpoint: false,
                    protected_initial_prompt: false,
                    interactive: interactive.clone(),
                };
                let prepared = provider
                    .approve_protected_programs(
                        &authority,
                        &unlock.launch,
                        request,
                        None,
                        unlock.review,
                    )
                    .map_err(|error| match error {
                        FolderApprovalError::Canceled => RevokeReason::FolderApprovalCanceled,
                        FolderApprovalError::Expired => RevokeReason::FolderApprovalExpired,
                        FolderApprovalError::Failed => RevokeReason::VerificationFailed,
                    })?;
                let (mut folder, programs) = prepared
                    .activate(&authority)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let collection = folder.mounted_store().1.key.identity();
                let ledger_directory = provider.catalog.vaults.get(&collection.vault)
                    .ok_or(RevokeReason::WorkspaceUnavailable)?.ledger_directory.clone();
                require_no_pending_release(&ledger_directory, collection, Some(session))
                    .map_err(|_| {
                        #[cfg(test)]
                        super::super::audit_events::record_milestone_3_mount_stage(
                            session,
                            "folder-release-check-after-approval",
                        );
                        RevokeReason::WorkspaceUnavailable
                    })?;
                if convert {
                    match protect_windows_folder(
                        &authority,
                        &unlock.launch,
                        || interactive.require_current().is_ok(),
                        &mut folder,
                        &path,
                    ) {
                        // What was moved can include originals that an
                        // interrupted conversion left unprotected.
                        Ok(true) => super::super::audit_events::publish_protected_storage(
                            session,
                            "moved-aside",
                            "found-while-locked",
                        ),
                        Ok(false) => {}
                        Err(error) => {
                            super::super::audit_events::publish_workspace_lifecycle_failure(
                                execution.profile,
                                session,
                                &format!("protected-folder-conversion {}", failure_kind(&error)),
                                raw_status(&error),
                            );
                            return Err(RevokeReason::WorkspaceUnavailable);
                        }
                    }
                }
                Ok(PreparedWorker::ProtectedFolder(Box::new(Approved {
                    folder,
                    programs,
                    launch: unlock.launch,
                    interactive: interactive.for_local_folder(managed),
                    path,
                    ledger_directory,
                })))
            });
        match task {
            Ok(task) => self.in_flight = Some((session, task)),
            Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
        }
        Ok(())
    }
}

impl Approved {
    pub(super) fn activate(
        mut self,
        runtime: &mut Runtime,
        staging: &Path,
    ) -> Result<(), WorkerError> {
        let collection = self.folder.mounted_store().1.key.identity();
        require_no_pending_release(
            &self.ledger_directory,
            collection,
            Some(self.folder.session()),
        )
        .map_err(|_| {
            #[cfg(test)]
            super::super::audit_events::record_milestone_3_mount_stage(
                self.folder.session(),
                "folder-release-check-before-mount",
            );
            WorkerError::ProtectedMount
        })?;
        runtime.attach_protected_folder(
            self.folder,
            self.programs,
            self.launch,
            self.interactive,
            &self.path,
            staging.to_owned(),
        )
    }
}

fn source_exists(launch: &LaunchIdentity, path: &Path) -> io::Result<bool> {
    launch
        .with_operator(|| match std::fs::symlink_metadata(path) {
            // Conversion refuses a file or link, or moves it aside.
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        })
        .map_err(|_| io::ErrorKind::PermissionDenied)?
}

/// A fixed label for the audit log: names the failing check, never a path.
fn failure_kind(error: &ConversionError<ImportSourceError>) -> &'static str {
    fn source(error: &ImportSourceError) -> &'static str {
        match error {
            ImportSourceError::Native(_) => "source-identity",
            ImportSourceError::Io(_) => "source-io",
            ImportSourceError::UnsupportedSource => "source-unsupported",
            ImportSourceError::SourceLink => "source-link",
            ImportSourceError::SourceOffline => "source-offline",
            ImportSourceError::SparseSource => "source-sparse",
            ImportSourceError::LengthMismatch => "source-length",
            ImportSourceError::AlternateStreams => "source-streams",
            ImportSourceError::CaseSensitiveDirectory => "source-case-sensitive",
            // The check label says which comparison saw the change.
            ImportSourceError::ChangedDuringScan(check) => check,
            ImportSourceError::Cancelled => "source-cancelled",
            ImportSourceError::Inventory(_) => "source-inventory",
            ImportSourceError::InventoryBlocked(_) => "source-blocked",
            _ => "source-other",
        }
    }
    match error {
        ConversionError::Original(error) | ConversionError::Stage(StageError::Source(error)) => {
            source(error)
        }
        ConversionError::Stage(StageError::Cancelled) => "stage-cancelled",
        ConversionError::Stage(StageError::Storage(_)) => "stage-storage",
        ConversionError::Stage(StageError::Authority(_)) => "stage-authority",
        ConversionError::Stage(StageError::ContentMismatch) => "stage-content",
        ConversionError::Stage(StageError::InventoryMismatch) => "stage-inventory",
        ConversionError::Stage(_) => "stage-other",
        ConversionError::Store(_) => "store",
        ConversionError::Cancelled => "cancelled",
        ConversionError::Mismatch => "mismatch",
    }
}

fn raw_status(error: &ConversionError<ImportSourceError>) -> Option<u32> {
    use vault_core::storage::sqlite;
    let io = match error {
        ConversionError::Original(ImportSourceError::Io(error))
        | ConversionError::Stage(StageError::Source(ImportSourceError::Io(error)))
        | ConversionError::Stage(StageError::Storage(sqlite::Error::Io(error)))
        | ConversionError::Store(DocumentError::Storage(sqlite::Error::Io(error))) => error,
        _ => return None,
    };
    io.raw_os_error().map(|code| code as u32)
}
