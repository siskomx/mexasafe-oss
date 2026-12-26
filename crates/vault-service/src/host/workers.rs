//! Host revocation and process cleanup independently from per-editor data I/O.

use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    SessionId,
    broker::{OpenState, Refusal, profiles, restore},
    document::Failure,
    folder::Failure as FolderFailure,
};

use crate::{
    coordinator::{self, Coordinator, DocumentTarget},
    databases::{postgres, sqlite::approval::SessionDatabase},
    documents::{
        approval::{Prepared, PreparedFolder},
        endpoint::{
            AppPolicyLookup, ExportSubmission, FileActionSubmission, HandoffSubmission,
            HistoryPreviewLookup, HistoryPreviewSubmission, RetentionSubmission, SessionDocument,
            workspace::windows::{
                WindowsWorkspace,
                lifecycle::CollectionSaveRetry,
                pool::{VolumeLease, WorkspacePool},
            },
        },
        folder::{
            ChildDirectorySnapshot, FolderApplications, FolderChildren, FolderSubmission,
            SessionFolder,
        },
    },
    ipc::windows::{
        LaunchIdentity,
        endpoint::{DocumentReadiness, Endpoint, explorer},
        service_user_sid,
    },
    isolation::windows::{
        self, CredentialDesktop, ReadyProcess, ReadySharedReader, RestrictedProcess,
        SuspendedProcess,
        named_workspace::{self, RunningWorkspace, SuccessorPoll, WorkspaceLaunch},
    },
    sessions::{ExecutionIdentity, RevokeReason},
    sharing::{PreparedSharedView, SharedDocumentMonitor},
};

use super::{
    broker::{APPROVAL_MS, database::Prepared as DatabaseApproval},
    interactive::InteractiveSession,
    shared_source::{self, Sources},
};

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const CLEANUP_POLL: Duration = Duration::from_millis(10);
const PIPE_POLL: Duration = Duration::from_millis(10);
const HANDOFF_INTAKE_CAPACITY: usize = 4;
const METADATA_INTAKE_CAPACITY: usize = 4;
const METADATA_SUBMISSION_WAIT: Duration = Duration::from_millis(600);

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use crate::documents::endpoint::workspace::{
    protected_folder_admission::ProgramAdmission,
    windows::winfsp::native::{
        protected_mount::ProtectedMount, protected_remote::ProtectedRemoteMount,
    },
};

pub struct Runtime {
    authority: Arc<Coordinator>,
    workers: BTreeMap<SessionId, Worker>,
    workspaces: BTreeMap<SessionId, WorkspaceWorker>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_mounts: BTreeMap<SessionId, (ProtectedMount, InteractiveSession)>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_shares: BTreeMap<SessionId, (ProtectedRemoteMount, InteractiveSession)>,
    workspace_pool: WorkspacePool,
    hosting: BTreeMap<SessionId, JoinHandle<()>>,
    handoff_send: SyncSender<HandoffIntake>,
    handoff_receive: Receiver<HandoffIntake>,
    metadata_send: SyncSender<MetadataIntake>,
    metadata_receive: Receiver<MetadataIntake>,
    shared_sources: Arc<Sources>,
}

pub(super) struct HandoffIntake {
    pub submission: HandoffSubmission,
    pub deadline: u64,
    source_queued: Arc<AtomicBool>,
}

impl Drop for HandoffIntake {
    fn drop(&mut self) {
        self.source_queued.store(false, Ordering::Release);
    }
}

pub(super) struct MetadataIntake {
    pub command: MetadataCommand,
    pub deadline: Instant,
}

pub(super) enum MetadataCommand {
    Submit(
        FolderSubmission,
        SyncSender<Result<SessionId, FolderFailure>>,
    ),
    Applications(
        FolderApplications,
        SyncSender<Result<profiles::Page, Refusal>>,
    ),
    Children(
        FolderChildren,
        SyncSender<Result<Option<ChildDirectorySnapshot>, FolderFailure>>,
    ),
    FileAction(
        FileActionSubmission,
        SyncSender<Result<restore::State, Refusal>>,
    ),
    Retention(
        RetentionSubmission,
        SyncSender<Result<vault_protocol::document::retention::State, Refusal>>,
    ),
    HistoryPreview(
        HistoryPreviewSubmission,
        SyncSender<Result<SessionId, Refusal>>,
    ),
    AppPolicy(
        AppPolicyLookup,
        SyncSender<Result<vault_protocol::document::app_policy::Page, Refusal>>,
    ),
    Export(
        ExportSubmission,
        SyncSender<Result<vault_protocol::broker::export::Receipt, Refusal>>,
    ),
    HistoryPreviewProfiles(
        HistoryPreviewLookup,
        SyncSender<Result<profiles::Page, Refusal>>,
    ),
}

struct Worker {
    process: RestrictedProcess,
    launch: Option<LaunchIdentity>,
    interactive: InteractiveSession,
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    terminating: bool,
}

struct WorkspaceWorker {
    running: RunningWorkspace,
    interactive: InteractiveSession,
}

pub(super) enum WorkerApproval {
    Document(Prepared),
    SharedView(PreparedSharedView),
    Folder(PreparedFolder),
    Database(DatabaseApproval),
}

impl WorkerApproval {
    pub(super) fn binding(&self) -> (SessionId, ExecutionIdentity) {
        match self {
            Self::Document(approval) => (approval.session(), approval.execution()),
            Self::SharedView(approval) => approval.binding(),
            Self::Folder(approval) => approval.binding(),
            Self::Database(approval) => {
                let (target, caller) = approval.binding();
                (target.session, caller)
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Isolation(windows::Error),
    Workspace(named_workspace::Error),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedMount,
    Thread(io::Error),
    AlreadyAttached,
    CleanupIncomplete,
    Interactive(RevokeReason),
}

impl Runtime {
    /// Attach the broker-verified view to the approved, suspended reader.
    /// The session worker owns the host connection until normal cleanup.
    pub fn attach_shared_view(
        &mut self,
        reader: ReadySharedReader,
        approval: PreparedSharedView,
    ) -> Result<(), Error> {
        let (session, caller) = approval.binding();
        if reader.session != session || reader.ready.execution() != caller {
            return Err(Error::Authority(coordinator::Error::Denied(
                crate::sessions::Denied::WrongCaller,
            )));
        }
        let interactive =
            InteractiveSession::observe(caller.windows_session).map_err(Error::Interactive)?;
        self.attach_ready(
            session,
            reader.ready,
            interactive,
            WorkerApproval::SharedView(approval),
        )
    }

    pub fn new(authority: Coordinator) -> Self {
        let (handoff_send, handoff_receive) = mpsc::sync_channel(HANDOFF_INTAKE_CAPACITY);
        let (metadata_send, metadata_receive) = mpsc::sync_channel(METADATA_INTAKE_CAPACITY);
        Self {
            authority: Arc::new(authority),
            workers: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_mounts: BTreeMap::new(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_shares: BTreeMap::new(),
            workspace_pool: WorkspacePool::default(),
            hosting: BTreeMap::new(),
            handoff_send,
            handoff_receive,
            metadata_send,
            metadata_receive,
            shared_sources: Arc::new(Sources::default()),
        }
    }

    pub fn authority(&self) -> &Coordinator {
        &self.authority
    }

    pub(super) fn open_state(&self, id: SessionId) -> Result<OpenState, coordinator::Error> {
        self.authority.observed_open_state(id)
    }

    pub(super) fn shared_authority(&self) -> Arc<Coordinator> {
        Arc::clone(&self.authority)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn live_protected_mount(
        &self,
        session: SessionId,
    ) -> Option<(&ProtectedMount, &InteractiveSession)> {
        let (mount, interactive) = self.protected_mounts.get(&session)?;
        interactive.require_current().ok()?;
        mount.is_alive().then_some((mount, interactive))
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn begin_folder_lock(&self, caller: ExecutionIdentity) -> Vec<SessionId> {
        self.protected_mounts
            .iter()
            .filter(|(_, (mount, _))| mount.is_alive() && mount.belongs_to(caller))
            .filter(|(_, (mount, _))| {
                mount.begin_lock();
                !mount.saves_finished()
            })
            .map(|(&id, _)| id)
            .collect()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn unmount_for_release(
        &mut self,
        review: &crate::documents::endpoint::workspace::windows::winfsp::native::protected_mount::MountedStopReview,
    ) -> bool {
        let session = review.source.mount.session;
        if !self
            .live_protected_mount(session)
            .is_some_and(|(mount, _)| mount.holds_release_source(review))
        {
            return false;
        }
        // The release receipt blocks another attachment. Keep the session
        // eligible for revocation until the approved publication finishes.
        self.shared_sources.remove_mount(session);
        drop(self.protected_mounts.remove(&session));
        true
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn attach_protected_folder(
        &mut self,
        mut folder: SessionFolder,
        programs: ProgramAdmission,
        launch: LaunchIdentity,
        interactive: InteractiveSession,
        path: &std::path::Path,
        staging: std::path::PathBuf,
    ) -> Result<(), Error> {
        let session = folder.session();
        if self.protected_mounts.contains_key(&session) {
            #[cfg(test)]
            super::audit_events::record_milestone_3_mount_stage(session, "folder-already-mounted");
            return Err(Error::AlreadyAttached);
        }
        interactive.require_current().map_err(|error| {
            #[cfg(test)]
            super::audit_events::record_milestone_3_mount_stage(
                session,
                "folder-interactive-check",
            );
            Error::Interactive(error)
        })?;
        let execution = launch.execution();
        let collection = folder.mounted_store().1.key.identity();
        let target = folder.metadata_target();
        let resources = target.resources.to_vec();
        let target = crate::coordinator::FolderMetadataTarget {
            resources: &resources,
            ..target
        };
        self.authority
            .deliver_folder_metadata(execution, target, || ())
            .map_err(|error| {
                #[cfg(test)]
                super::audit_events::record_milestone_3_mount_stage(
                    session,
                    &format!("folder-mount-authority {error:?}"),
                );
                Error::Authority(error)
            })?;
        let mount = ProtectedMount::start(
            self.shared_authority(),
            folder,
            programs,
            launch,
            path,
            staging,
        )
        .map_err(|(stage, status)| {
            super::audit_events::publish_workspace_lifecycle_failure(
                execution.profile,
                session,
                stage,
                Some(status as u32),
            );
            Error::ProtectedMount
        })?;
        self.authority
            .mark_protected_mount_ready(execution, target, collection)
            .map_err(|error| {
                #[cfg(test)]
                super::audit_events::record_milestone_3_mount_stage(
                    session,
                    &format!("folder-mount-ready {error:?}"),
                );
                Error::Authority(error)
            })?;
        #[cfg(test)]
        super::audit_events::record_milestone_3_mount_stage(session, "folder-mount-active");
        self.shared_sources
            .register_mount(session, &mount, &interactive);
        self.protected_mounts.insert(session, (mount, interactive));
        Ok(())
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn attach_protected_share(
        &mut self,
        session: SessionId,
        mount: ProtectedRemoteMount,
        interactive: InteractiveSession,
    ) -> Result<(), Error> {
        if self.has_attachment(session) {
            return Err(Error::AlreadyAttached);
        }
        interactive.require_current().map_err(Error::Interactive)?;
        mount.require_current().map_err(Error::Authority)?;
        self.protected_shares.insert(session, (mount, interactive));
        Ok(())
    }

    pub(super) fn with_shared_sources(mut self, policy: shared_source::Policy) -> Self {
        self.shared_sources = Arc::new(Sources::new(policy));
        self
    }

    pub(super) fn with_workspace_volumes(
        mut self,
        roots: impl IntoIterator<Item = (String, crate::installed_policy::WorkspaceBackend)>,
    ) -> Self {
        self.workspace_pool = WorkspacePool::from_installed(roots);
        self
    }

    pub(super) fn workspace_pool(&self) -> WorkspacePool {
        self.workspace_pool.clone()
    }

    pub(super) fn shared_sources(&self) -> Arc<Sources> {
        Arc::clone(&self.shared_sources)
    }

    pub(super) fn permits_hosting(
        &self,
        caller: vault_core::policy::PrincipalId,
        vault: vault_protocol::VaultId,
        resource: vault_protocol::ResourceId,
    ) -> bool {
        self.shared_sources.permits(caller, vault, resource)
    }

    pub(super) fn permits_hosting_edit(
        &self,
        caller: vault_core::policy::PrincipalId,
        vault: vault_protocol::VaultId,
        resource: vault_protocol::ResourceId,
    ) -> bool {
        self.shared_sources.permits_edit(caller, vault, resource)
    }

    pub(super) fn attach_hosting(
        &mut self,
        session: SessionId,
        approval: Prepared,
        interactive: InteractiveSession,
    ) -> Result<(), Error> {
        if self.has_attachment(session) {
            return Err(Error::AlreadyAttached);
        }
        let execution = approval.execution();
        if approval.session() != session
            || execution.profile != crate::installed_policy::HOST_SNAPSHOT_PROFILE
        {
            return Err(Error::Authority(coordinator::Error::Denied(
                crate::sessions::Denied::WrongCaller,
            )));
        }
        self.authority
            .validate_worker_attachment(session, execution)
            .map_err(Error::Authority)?;
        interactive.require_current().map_err(Error::Interactive)?;
        let authority = Arc::clone(&self.authority);
        let sources = Arc::clone(&self.shared_sources);
        let task = thread::Builder::new()
            .name("mexasafe-shared-owner".into())
            .spawn(move || {
                let credential = approval.credential();
                if let Ok(mut document) = approval.activate(&authority)
                    && let Some(source) = sources.register(execution, document.target(), credential)
                {
                    while interactive.require_current().is_ok()
                        && authority
                            .authorize_view(execution, document.target())
                            .is_ok()
                    {
                        source.poll(&authority, &mut document, interactive.clone());
                        thread::sleep(PIPE_POLL);
                    }
                }
                let _ = authority.revoke(session, RevokeReason::IsolationFailed);
            })
            .map_err(Error::Thread)?;
        self.hosting.insert(session, task);
        Ok(())
    }

    pub(super) fn next_handoff(&self) -> Option<HandoffIntake> {
        while let Ok(intake) = self.handoff_receive.try_recv() {
            if self.authority.now() < intake.deadline {
                return Some(intake);
            }
        }
        None
    }

    pub(super) fn workspace_handoff_source(
        &self,
        session: SessionId,
        owner: ExecutionIdentity,
    ) -> Option<(DocumentTarget, ExecutionIdentity)> {
        let workspace = &self.workspaces.get(&session)?.running;
        let execution = workspace.launch_identity().execution();
        if !execution.same_sign_in(owner) {
            return None;
        }
        let (_, interactive) = self.worker_launch(session, execution)?;
        interactive.require_current().ok()?;
        Some((workspace.target(), execution))
    }

    pub(super) fn handoff_launch(
        &self,
        submission: &HandoffSubmission,
    ) -> Option<(LaunchIdentity, InteractiveSession)> {
        let (launch, interactive) =
            self.worker_launch(submission.target.session, submission.caller)?;
        Some((
            launch.for_profile(submission.request.recipient).ok()?,
            interactive,
        ))
    }

    pub(super) fn next_metadata_command(&self) -> Option<MetadataIntake> {
        self.metadata_receive.try_recv().ok()
    }

    pub(super) fn require_folder_worker(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Option<(&LaunchIdentity, InteractiveSession)> {
        self.authority
            .authorize_folder_selection(caller, target)
            .ok()?;
        let (launch, interactive) = self.worker_launch(target.session, caller)?;
        interactive.require_current().ok()?;
        Some((launch, interactive))
    }

    pub(super) fn require_file_action_worker(
        &self,
        submission: &FileActionSubmission,
    ) -> Option<&LaunchIdentity> {
        let (launch, interactive) =
            self.worker_launch(submission.source.session, submission.caller)?;
        interactive.require_current().ok()?;
        self.authority
            .deliver_metadata_action(
                submission.caller,
                submission.source,
                submission.request.operation(),
                |granted| granted || submission.request.is_status(),
            )
            .ok()?
            .then_some(launch)
    }

    pub(super) fn require_metadata_worker(
        &self,
        caller: ExecutionIdentity,
        source: DocumentTarget,
        operation: vault_protocol::Operation,
    ) -> Option<(&LaunchIdentity, InteractiveSession)> {
        let (launch, interactive) = self.worker_launch(source.session, caller)?;
        interactive.require_current().ok()?;
        self.authority
            .deliver_metadata_action(caller, source, operation, |granted| granted)
            .ok()?
            .then_some((launch, interactive))
    }

    pub(super) fn require_history_worker(
        &self,
        submission: &RetentionSubmission,
    ) -> Option<(&LaunchIdentity, InteractiveSession)> {
        let (launch, interactive) =
            self.worker_launch(submission.source.session, submission.caller)?;
        interactive.require_current().ok()?;
        self.authority
            .deliver_document_metadata(submission.caller, submission.source, || ())
            .ok()?;
        Some((launch, interactive))
    }

    fn worker_launch(
        &self,
        session: SessionId,
        caller: ExecutionIdentity,
    ) -> Option<(&LaunchIdentity, InteractiveSession)> {
        if let Some(workspace) = self.workspaces.get(&session) {
            let launch = workspace.running.launch_identity();
            if launch.execution() != caller || workspace.running.has_stopped().ok()? {
                return None;
            }
            return Some((launch, workspace.interactive.clone()));
        }
        let worker = self.workers.get(&session)?;
        let launch = worker.launch.as_ref()?;
        if launch.execution() != caller
            || worker.terminating
            || worker.thread.is_finished()
            || worker.process.has_exited().ok()?
        {
            return None;
        }
        Some((launch, worker.interactive.clone()))
    }

    pub(super) fn renewal_workers(
        &self,
    ) -> impl Iterator<Item = (SessionId, &LaunchIdentity, InteractiveSession)> {
        self.workers
            .iter()
            .filter_map(|(&id, worker)| {
                let launch = worker.launch.as_ref()?;
                if worker.terminating || worker.thread.is_finished() {
                    return None;
                }
                Some((id, launch, worker.interactive.clone()))
            })
            .chain(self.workspaces.iter().filter_map(|(&id, worker)| {
                if worker.running.has_stopped().ok()? {
                    return None;
                }
                Some((
                    id,
                    worker.running.launch_identity(),
                    worker.interactive.clone(),
                ))
            }))
    }

    pub(super) fn collection_save_retry(&self, session: SessionId) -> Option<CollectionSaveRetry> {
        self.workspaces
            .get(&session)?
            .running
            .collection_save_retry()
    }

    pub(super) fn credential_desktop(
        &self,
        session: SessionId,
    ) -> Result<Option<CredentialDesktop>, Error> {
        let Some(worker) = self.workspaces.get(&session) else {
            return Ok(None);
        };
        worker
            .running
            .credential_desktop()
            .map_err(Error::Workspace)
    }

    pub(super) fn folder_credential_desktop(
        &self,
        folder: SessionId,
    ) -> Result<Option<CredentialDesktop>, Error> {
        for (&session, worker) in &self.workspaces {
            if self
                .authority
                .is_live_folder_child(folder, session)
                .map_err(Error::Authority)?
                && !worker.running.has_stopped().map_err(Error::Workspace)?
                && let Some(desktop) = worker
                    .running
                    .credential_desktop()
                    .map_err(Error::Workspace)?
            {
                return Ok(Some(desktop));
            }
        }
        Ok(None)
    }

    fn has_attachment(&self, session: SessionId) -> bool {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if self.protected_shares.contains_key(&session) {
            return true;
        }
        self.workers.contains_key(&session)
            || self.workspaces.contains_key(&session)
            || self.hosting.contains_key(&session)
    }

    pub(super) fn attach_named_workspace(
        &mut self,
        suspended: SuspendedProcess,
        interactive: InteractiveSession,
        approval: Prepared,
        launch: WorkspaceLaunch,
    ) -> Result<(), Error> {
        let session = approval.session();
        if self.has_attachment(session) {
            return Err(Error::AlreadyAttached);
        }
        let execution = suspended.execution();
        if approval.execution() != execution {
            return Err(Error::Authority(coordinator::Error::Denied(
                crate::sessions::Denied::WrongCaller,
            )));
        }
        self.authority
            .validate_worker_attachment(session, execution)
            .map_err(Error::Authority)?;
        interactive.require_current().map_err(Error::Interactive)?;
        let document = approval
            .activate_reader(&self.authority)
            .map_err(Error::Authority)?;
        let running = suspended
            .start_brokered_workspace(Arc::clone(&self.authority), document, launch)
            .map_err(Error::Workspace)?;
        self.workspaces.insert(
            session,
            WorkspaceWorker {
                running,
                interactive,
            },
        );
        Ok(())
    }

    pub(super) fn attach_shared_workspace(
        &mut self,
        suspended: SuspendedProcess,
        interactive: InteractiveSession,
        workspace: WindowsWorkspace,
        volume: VolumeLease,
    ) -> Result<(), Error> {
        let target = workspace.target();
        if self.has_attachment(target.session) {
            return Err(Error::AlreadyAttached);
        }
        let execution = suspended.execution();
        self.authority
            .authorize_view(execution, target)
            .map_err(Error::Authority)?;
        interactive.require_current().map_err(Error::Interactive)?;
        let timeout_ms = workspace.shared_request_timeout_ms();
        let running = suspended
            .start_verified_workspace(Arc::clone(&self.authority), workspace, volume, timeout_ms)
            .map_err(Error::Workspace)?;
        self.workspaces.insert(
            target.session,
            WorkspaceWorker {
                running,
                interactive,
            },
        );
        Ok(())
    }

    pub(super) fn attach_ready(
        &mut self,
        session: SessionId,
        ready: ReadyProcess,
        interactive: InteractiveSession,
        approval: WorkerApproval,
    ) -> Result<(), Error> {
        if self.has_attachment(session) {
            return Err(Error::AlreadyAttached);
        }
        let identity = ready.execution();
        if approval.binding() != (session, identity) {
            return Err(Error::Authority(coordinator::Error::Denied(
                crate::sessions::Denied::WrongCaller,
            )));
        }
        self.authority
            .validate_worker_attachment(session, identity)
            .map_err(Error::Authority)?;
        let needs_connection = matches!(
            &approval,
            WorkerApproval::Document(_) | WorkerApproval::SharedView(_)
        );
        let launch_failure = if needs_connection {
            RevokeReason::ApplicationLaunchFailed
        } else {
            RevokeReason::IsolationFailed
        };
        if needs_connection {
            self.authority
                .set_application_connecting(session, identity, true)
                .map_err(Error::Authority)?;
        }
        let prepared = ready.resume();
        let (process, endpoint, launch) = match prepared {
            Ok(pair) => pair,
            Err(error) => {
                self.authority
                    .revoke(session, launch_failure)
                    .map_err(Error::Authority)?;
                return Err(Error::Isolation(error));
            }
        };
        let explorer = if let WorkerApproval::Folder(folder) = &approval
            && folder.is_explorer()
        {
            match service_user_sid()
                .map_err(|_| io::Error::other("Explorer service identity unavailable"))
                .and_then(|owner| {
                    explorer::Endpoint::create(
                        &owner,
                        &launch,
                        folder.uses_scoped_explorer_endpoint().then_some(session),
                    )
                    .map_err(|error| io::Error::other(format!("Explorer endpoint: {error:?}")))
                }) {
                Ok(endpoint) => {
                    #[cfg(test)]
                    let endpoint = {
                        let mut endpoint = endpoint;
                        if let Some(root) = super::installed::folder_first_fixture_root() {
                            let name = format!(
                                "explorer-trace-{:032x}.txt",
                                u128::from_be_bytes(session.0)
                            );
                            endpoint.record_fixture_trace(root.join(name));
                        }
                        endpoint
                    };
                    Some(endpoint)
                }
                Err(error) => {
                    self.authority
                        .revoke(session, launch_failure)
                        .map_err(Error::Authority)?;
                    return Err(Error::Thread(error));
                }
            }
        } else {
            None
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let launch = matches!(
            &approval,
            WorkerApproval::Document(_) | WorkerApproval::Folder(_)
        )
        .then_some(launch);
        let thread_cancel = Arc::clone(&cancel);
        let authority = Arc::clone(&self.authority);
        let handoff_send = self.handoff_send.clone();
        let metadata_send = self.metadata_send.clone();
        let thread_interactive = interactive.clone();
        let running = thread::Builder::new()
            .name("mexasafe-session-pipe".into())
            .spawn(move || {
                worker_loop(
                    authority,
                    endpoint,
                    approval,
                    &thread_cancel,
                    thread_interactive,
                    &handoff_send,
                    &metadata_send,
                    explorer,
                );
            });
        let running = match running {
            Ok(thread) => thread,
            Err(error) => {
                self.authority
                    .revoke(session, launch_failure)
                    .map_err(Error::Authority)?;
                return Err(Error::Thread(error));
            }
        };
        // Retain ownership even if startup crossed the approval deadline. A
        // cleanup pass must still observe both the process and thread exiting.
        self.workers.insert(
            session,
            Worker {
                process,
                launch,
                interactive,
                cancel,
                thread: running,
                terminating: false,
            },
        );
        Ok(())
    }

    pub fn tick(&mut self) -> Result<(), Error> {
        self.reap()?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        for (&id, (mount, interactive)) in &self.protected_mounts {
            let reason = match interactive.require_current() {
                // An idle folder can still be sealing the end of a long copy.
                Err(reason @ RevokeReason::FolderIdle { .. }) if mount.is_alive() => {
                    mount.begin_lock();
                    mount.saves_finished().then_some(reason)
                }
                Err(reason) => Some(reason),
                Ok(()) if !mount.is_alive() => Some(RevokeReason::WorkspaceUnavailable),
                Ok(()) if mount.locking() && mount.saves_finished() => {
                    Some(RevokeReason::UserLocked)
                }
                Ok(()) => None,
            };
            if let Some(reason) = reason {
                self.authority
                    .revoke(id, reason)
                    .map_err(Error::Authority)?;
            }
        }
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        for (&id, (mount, interactive)) in &self.protected_shares {
            let reason = interactive
                .require_current()
                .err()
                .or_else(|| (!mount.is_alive()).then_some(RevokeReason::WorkspaceUnavailable));
            if let Some(reason) = reason {
                self.authority
                    .revoke(id, reason)
                    .map_err(Error::Authority)?;
            }
        }
        for (&id, worker) in &mut self.workers {
            let process_exited = worker.process.has_exited().map_err(Error::Isolation)?;
            if process_exited || worker.thread.is_finished() {
                self.authority
                    .revoke_exited_worker(id, process_exited)
                    .map_err(Error::Authority)?;
            } else if !worker.process.required_modules_current() {
                self.authority
                    .revoke(id, RevokeReason::ApplicationModuleUnavailable)
                    .map_err(Error::Authority)?;
            }
        }
        for (&id, worker) in &mut self.workspaces {
            let profile = worker.running.launch_identity().execution().profile;
            if let Err(reason) = worker.interactive.require_current() {
                self.authority
                    .revoke(id, reason)
                    .map_err(Error::Authority)?;
                super::audit_events::publish_workspace_lifecycle_failure(
                    profile,
                    id,
                    "workspace-interactive-session-lost",
                    worker.running.application_exit_code().ok().flatten(),
                );
            } else if !worker.running.companion_runtime_current() {
                self.authority
                    .revoke(id, RevokeReason::IsolationFailed)
                    .map_err(Error::Authority)?;
                if worker.running.successor_confirmation_pending() {
                    super::audit_events::publish_workspace_lifecycle_failure(
                        profile,
                        id,
                        "launcher-successor-companion-lease-lost",
                        None,
                    );
                } else {
                    super::audit_events::publish_workspace_lifecycle_failure(
                        profile,
                        id,
                        "workspace-runtime-lease-lost",
                        worker.running.application_exit_code().ok().flatten(),
                    );
                }
            } else if let Err(error) = worker.running.require_helpers_live() {
                let revoked = self.authority.revoke(id, RevokeReason::IsolationFailed);
                super::broker::workspace_process_failure(profile, id, error);
                revoked.map_err(Error::Authority)?;
            } else if worker.running.has_stopped().map_err(Error::Workspace)? {
                let handoff_failed = match worker.running.poll_successor() {
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    Ok(SuccessorPoll::Pending) => continue,
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    Ok(SuccessorPoll::Confirmed) => {
                        super::audit_events::publish_workspace_successor_transfer(profile, id);
                        continue;
                    }
                    Ok(SuccessorPoll::Inactive) => false,
                    Err(failure) => {
                        super::audit_events::publish_workspace_lifecycle_failure(
                            profile,
                            id,
                            failure.stage,
                            failure.status.map(|status| status as u32),
                        );
                        true
                    }
                };
                let exit_code = worker.running.application_exit_code().ok().flatten();
                if exit_code == Some(0)
                    && !worker
                        .running
                        .settle_clean_exit()
                        .map_err(Error::Workspace)?
                {
                    continue;
                }
                let interrupted_delivery = self
                    .authority
                    .revoke_exited_worker(id, exit_code.is_some())
                    .map_err(Error::Authority)?;
                if interrupted_delivery && !handoff_failed {
                    let stage = if exit_code == Some(0)
                        && worker.running.verified_companion_successor_present()
                    {
                        "application-exited-with-verified-successor"
                    } else if exit_code.is_some() {
                        "application-exited-before-delivery"
                    } else {
                        "workspace-stopped-before-delivery"
                    };
                    super::audit_events::publish_workspace_lifecycle_failure(
                        profile, id, stage, exit_code,
                    );
                }
            } else if !worker.running.required_modules_current() {
                self.authority
                    .revoke(id, RevokeReason::ApplicationModuleUnavailable)
                    .map_err(Error::Authority)?;
                super::audit_events::publish_workspace_lifecycle_failure(
                    profile,
                    id,
                    "workspace-required-module-unavailable",
                    None,
                );
            }
        }
        for (&id, task) in &self.hosting {
            if task.is_finished() {
                self.authority
                    .revoke(id, RevokeReason::IsolationFailed)
                    .map_err(Error::Authority)?;
            }
        }
        self.reap()
    }

    pub fn shutdown(&mut self, timeout: Duration) -> Result<(), Error> {
        self.authority.shutdown().map_err(Error::Authority)?;
        let started = Instant::now();
        loop {
            self.reap()?;
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            let protected_mounts_empty =
                self.protected_mounts.is_empty() && self.protected_shares.is_empty();
            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
            let protected_mounts_empty = true;
            if self.workers.is_empty()
                && self.workspaces.is_empty()
                && self.hosting.is_empty()
                && protected_mounts_empty
            {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err(Error::CleanupIncomplete);
            }
            thread::sleep(CLEANUP_POLL.min(timeout.saturating_sub(started.elapsed())));
        }
    }

    fn reap(&mut self) -> Result<(), Error> {
        let pending = self.authority.pending_cleanup().map_err(Error::Authority)?;
        let mut first_error = None;
        // Signal every revoked app before any provider detach can block this pass.
        for &(id, reason) in &pending {
            if let Err(error) = self.stop_revoked_app(id, reason) {
                first_error.get_or_insert(error);
            }
        }
        for (id, reason) in pending {
            if let Err(error) = self.reap_session(id, reason) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn stop_revoked_app(&mut self, id: SessionId, reason: RevokeReason) -> Result<(), Error> {
        if let Some(worker) = self.workers.get_mut(&id) {
            worker.cancel.store(true, Ordering::Release);
            if !worker.terminating && !matches!(worker.process.has_exited(), Ok(true)) {
                worker
                    .process
                    .request_termination()
                    .map_err(Error::Isolation)?;
                worker.terminating = true;
            }
        }
        if let Some(worker) = self.workspaces.get_mut(&id) {
            worker
                .running
                .begin_shutdown(reason)
                .map_err(Error::Workspace)?;
        }
        Ok(())
    }

    fn reap_session(&mut self, id: SessionId, reason: RevokeReason) -> Result<(), Error> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            self.shared_sources.remove_mount(id);
            if let Some(mounted) = self.protected_mounts.remove(&id) {
                // Report the coordinator's winning revocation reason once, after
                // releasing the mount. A pending child can delay final cleanup.
                drop(mounted);
                if let RevokeReason::FolderIdle { minutes } = reason {
                    super::audit_events::publish_folder_idle_lock(id, minutes);
                }
            }
            drop(self.protected_shares.remove(&id));
        }
        if let Some(task) = self.hosting.get(&id) {
            if !task.is_finished() {
                return Ok(());
            }
            self.hosting
                .remove(&id)
                .ok_or(Error::CleanupIncomplete)?
                .join()
                .map_err(|_| Error::CleanupIncomplete)?;
        }
        if let Some(worker) = self.workers.get_mut(&id) {
            if !worker.process.has_exited().map_err(Error::Isolation)?
                || !worker.thread.is_finished()
            {
                return Ok(());
            }
            let worker = self.workers.remove(&id).ok_or(Error::CleanupIncomplete)?;
            // The finished thread has dropped its connection and document key.
            worker.thread.join().map_err(|_| Error::CleanupIncomplete)?;
        }
        if let Some(worker) = self.workspaces.get_mut(&id) {
            if !worker
                .running
                .poll_shutdown(reason)
                .map_err(Error::Workspace)?
            {
                return Ok(());
            }
            // Unlike an early process exit, the authority can expire delivery
            // before the workspace loop observes that the process stopped.
            if reason == RevokeReason::DocumentDeliveryTimedOut {
                super::audit_events::publish_workspace_delivery_timeout(
                    worker.running.launch_identity().execution().profile,
                    id,
                );
            }
            self.workspaces.remove(&id);
        }
        self.authority.finish_cleanup(id).map_err(Error::Authority)
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.authority.shutdown();
        for worker in self.workers.values() {
            worker.cancel.store(true, Ordering::Release);
        }
    }
}

enum ActiveResource {
    Document(SessionDocument),
    SharedView(DocumentTarget, SharedDocumentMonitor),
    Folder(SessionFolder),
    Database(SessionDatabase),
}

#[expect(
    clippy::too_many_arguments,
    reason = "the worker owns distinct channels, session state and cancellation inputs"
)]
fn worker_loop(
    authority: Arc<Coordinator>,
    mut endpoint: Endpoint,
    approval: WorkerApproval,
    cancel: &AtomicBool,
    interactive: InteractiveSession,
    handoff_send: &SyncSender<HandoffIntake>,
    metadata_send: &SyncSender<MetadataIntake>,
    mut explorer: Option<explorer::Endpoint>,
) {
    let (session, execution) = approval.binding();
    if let Err(reason) = interactive.require_current() {
        let _ = authority.revoke(session, reason);
        return;
    }
    if matches!(
        &approval,
        WorkerApproval::Document(_) | WorkerApproval::SharedView(_)
    ) {
        while !cancel.load(Ordering::Acquire) {
            if authority
                .validate_worker_attachment(session, execution)
                .is_err()
            {
                return;
            }
            match endpoint.poll_document_readiness(&authority, session) {
                Ok(DocumentReadiness::Ready) => {
                    if authority
                        .set_application_connecting(session, execution, false)
                        .is_err()
                    {
                        return;
                    }
                    break;
                }
                Ok(DocumentReadiness::Waiting) => thread::sleep(PIPE_POLL),
                Ok(DocumentReadiness::Locked) => return,
                Err(crate::ipc::windows::endpoint::Error::RequiredModuleUnavailable) => {
                    let _ = authority.revoke(session, RevokeReason::ApplicationModuleUnavailable);
                    return;
                }
                Err(_) => {
                    let _ = authority.revoke(session, RevokeReason::ApplicationDidNotConnect);
                    return;
                }
            }
        }
        if cancel.load(Ordering::Acquire) {
            return;
        }
        if let Err(reason) = interactive.require_current() {
            let _ = authority.revoke(session, reason);
            return;
        }
    }
    let active = match approval {
        WorkerApproval::Document(approval) if endpoint.opens_read_handle() => approval
            .activate_reader(&authority)
            .map(ActiveResource::Document),
        WorkerApproval::Document(approval) => {
            approval.activate(&authority).map(ActiveResource::Document)
        }
        WorkerApproval::SharedView(approval) => {
            let Ok((target, client, name)) = approval.activate_reader(&authority) else {
                return;
            };
            if client.deadline().is_none() {
                let _ = authority.revoke(session, RevokeReason::SharedHostUnavailable);
                return;
            }
            let deadline = Instant::now()
                + Duration::from_millis(vault_protocol::broker::INITIAL_DOCUMENT_DELIVERY_MS);
            match endpoint.deliver_initial_shared_reader(&authority, client, &name, deadline) {
                Ok(monitor) => Ok(ActiveResource::SharedView(target, monitor)),
                Err(_) => {
                    let _ = authority.revoke(session, RevokeReason::IsolationFailed);
                    return;
                }
            }
        }
        WorkerApproval::Folder(approval) => {
            approval.activate(&authority).map(ActiveResource::Folder)
        }
        WorkerApproval::Database(DatabaseApproval::Sqlite(approval)) => {
            approval.activate(&authority).map(ActiveResource::Database)
        }
        WorkerApproval::Database(DatabaseApproval::Postgres(approval)) => {
            run_postgres(authority, &mut endpoint, approval, cancel);
            return;
        }
        WorkerApproval::Database(DatabaseApproval::SqlServer(approval)) => {
            let Some(mut database) = approval.activate(Arc::clone(&authority)) else {
                let _ = authority.revoke(session, RevokeReason::VerificationFailed);
                return;
            };
            while !cancel.load(Ordering::Acquire) && database.is_current() {
                if let Err(reason) = interactive.require_current() {
                    let _ = authority.revoke(session, reason);
                    break;
                }
                match endpoint.poll_sql_server(&mut database) {
                    Ok(true) => {}
                    Ok(false) => thread::sleep(PIPE_POLL),
                    Err(_) => break,
                }
            }
            return;
        }
    };
    let Ok(mut active) = active else { return };
    let handoff_queued = Arc::new(AtomicBool::new(false));
    while !cancel.load(Ordering::Acquire) {
        let processed = match &mut active {
            ActiveResource::SharedView(target, monitor) => {
                if monitor.deadline().is_none() || monitor.is_finished() {
                    let _ = authority.revoke(session, RevokeReason::SharedHostUnavailable);
                    break;
                }
                endpoint.poll_shared_reader_control(&authority, RESPONSE_TIMEOUT, *target)
            }
            ActiveResource::Document(document) => endpoint.poll_one(
                &authority,
                RESPONSE_TIMEOUT,
                document,
                |submission| {
                    interactive
                        .require_current()
                        .map_err(|_| Failure::AccessDenied)?;
                    if handoff_queued.swap(true, Ordering::AcqRel) {
                        return Err(Failure::Unavailable);
                    }
                    let intake = HandoffIntake {
                        submission,
                        deadline: authority.now().saturating_add(APPROVAL_MS),
                        source_queued: Arc::clone(&handoff_queued),
                    };
                    // The previous intake can become a pending approval
                    // between the endpoint's first check and reserving this slot.
                    submission.check_authority(&authority)?;
                    handoff_send
                        .try_send(intake)
                        .map_err(|_| Failure::Unavailable)
                },
                |submission| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    let is_status = submission.request.is_status();
                    match ask_metadata(metadata_send, |reply| {
                        MetadataCommand::FileAction(submission, reply)
                    }) {
                        Ok(outcome) => outcome,
                        Err(FolderFailure::Unconfirmed) if !is_status => {
                            Ok(restore::State::Unconfirmed)
                        }
                        Err(_) => Err(Refusal::Unavailable),
                    }
                },
                |submission| {
                    use crate::documents::endpoint::RetentionAction;
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    let start = !matches!(submission.action, RetentionAction::Status(_));
                    match ask_metadata(metadata_send, |reply| {
                        MetadataCommand::Retention(submission, reply)
                    }) {
                        Ok(result) => result,
                        Err(FolderFailure::Unconfirmed) if start => {
                            Ok(vault_protocol::document::retention::State::Unconfirmed)
                        }
                        Err(_) => Err(Refusal::Unavailable),
                    }
                },
                |submission| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    ask_metadata(metadata_send, |reply| {
                        MetadataCommand::HistoryPreview(submission, reply)
                    })
                    .map_err(|_| Refusal::Unavailable)?
                },
                |lookup| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    ask_metadata(metadata_send, |reply| {
                        MetadataCommand::HistoryPreviewProfiles(lookup, reply)
                    })
                    .map_err(|_| Refusal::Unavailable)?
                },
                |lookup| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    ask_metadata(metadata_send, |reply| {
                        MetadataCommand::AppPolicy(lookup, reply)
                    })
                    .map_err(|_| Refusal::Unavailable)?
                },
                |submission| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    ask_metadata(metadata_send, |reply| {
                        MetadataCommand::Export(submission, reply)
                    })
                    .map_err(|_| Refusal::Unavailable)?
                },
            ),
            ActiveResource::Database(database) => endpoint.poll_database(&authority, database),
            ActiveResource::Folder(folder) => {
                let submit = |submission| {
                    interactive
                        .require_current()
                        .map_err(|_| FolderFailure::AccessDenied)?;
                    // Rendezvous with the broker so it can cancel an open
                    // whose result this endpoint never received.
                    let (reply, result) = mpsc::sync_channel(0);
                    await_metadata_reply(
                        metadata_send,
                        MetadataCommand::Submit(submission, reply),
                        result,
                    )?
                };
                let discover = |lookup| {
                    interactive.require_current().map_err(|_| Refusal::Denied)?;
                    ask_metadata(metadata_send, |reply| {
                        MetadataCommand::Applications(lookup, reply)
                    })
                    .map_err(|_| Refusal::Unavailable)?
                };
                if let Some(explorer) = explorer.as_mut() {
                    explorer
                        .poll(
                            &authority,
                            folder,
                            || interactive.require_current().is_ok(),
                            submit,
                            discover,
                        )
                        .map(|()| false)
                } else {
                    endpoint.poll_folder(
                        &authority,
                        RESPONSE_TIMEOUT,
                        folder,
                        submit,
                        discover,
                        |lookup| {
                            interactive
                                .require_current()
                                .map_err(|_| FolderFailure::AccessDenied)?;
                            ask_metadata(metadata_send, |reply| {
                                MetadataCommand::Children(lookup, reply)
                            })
                            .unwrap_or(Ok(None))
                        },
                    )
                }
            }
        };
        match processed {
            Ok(true) => {}
            Ok(false) => thread::sleep(PIPE_POLL),
            Err(_) => {
                let _ = authority.revoke(session, RevokeReason::IsolationFailed);
                break;
            }
        }
    }
}

fn ask_metadata<R>(
    send: &SyncSender<MetadataIntake>,
    make_command: impl FnOnce(SyncSender<R>) -> MetadataCommand,
) -> Result<R, FolderFailure> {
    let (reply, result) = mpsc::sync_channel(1);
    await_metadata_reply(send, make_command(reply), result)
}

fn await_metadata_reply<R>(
    send: &SyncSender<MetadataIntake>,
    command: MetadataCommand,
    result: Receiver<R>,
) -> Result<R, FolderFailure> {
    let deadline = Instant::now() + METADATA_SUBMISSION_WAIT;
    send.try_send(MetadataIntake { command, deadline })
        .map_err(|_| FolderFailure::Unavailable)?;
    result
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| FolderFailure::Unconfirmed)
}

fn run_postgres(
    authority: Arc<Coordinator>,
    endpoint: &mut Endpoint,
    approval: postgres::session::Prepared,
    cancel: &AtomicBool,
) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    if let Ok(session) = approval.activate(&authority) {
        runtime.block_on(async {
            let Some(mut gateway) = session.connect(authority).await else {
                return;
            };
            while !cancel.load(Ordering::Acquire) && gateway.is_connected() {
                match endpoint.poll_postgres(&mut gateway).await {
                    Ok(true) => {}
                    Ok(false) => tokio::time::sleep(PIPE_POLL).await,
                    Err(_) => break,
                }
            }
        });
    }
    // The gateway and runtime tasks drop the connection. Do not hold host
    // cleanup for any OS hostname resolution that outlives its deadline.
    runtime.shutdown_timeout(Duration::ZERO);
}
