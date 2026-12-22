//! Queue one hardware management ceremony and retain its result briefly.

use std::{
    collections::VecDeque,
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::documents::migration::FolderSource;
use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{RecipientIdentity, recovery::PackageKey},
        sqlite,
    },
};
use vault_protocol::{
    Operation, ProfileId, RequestId, VaultId,
    broker::{
        Refusal, delete,
        enrollment::{INITIAL_ENROLLMENT_MS, Request, State},
        import, inventory, recovery, restore, share,
    },
};
use zeroize::Zeroizing;

use crate::{
    auth::{
        ledger::{
            self, CollectionImportStatus, FolderMigrationStatus,
            change_receipts::Binding as ChangeReceipt, export_receipts::ReceiptOwner,
            recovery::RecoveryStatus,
        },
        recovery_media,
    },
    coordinator::{
        self, ApprovalIntent, AuthenticationAttempt, Coordinator, DeleteScope, DeletedRestoreScope,
        EnrollmentAttempt, RecoveryAttempt, RestoreScope, SetupAttempt,
    },
    documents::{
        migration::{PreflightError, StageError},
        provision::{self, SetupAuthorization},
    },
    host::interactive::InteractiveSession,
    ipc::windows::{ImportSourceError, LaunchIdentity},
    sessions::RevokeReason,
};

use super::super::recovery::{self as workflow, Material, Outcome, Recovery};
use super::super::setup::{
    self, DatabaseSetup, FirstImport, FolderMigration, PendingSetup, SubmittedImport,
};
use super::super::sharing;
use super::super::{
    ApprovalRequest, Configuration,
    provider::{DocumentChange, RestoreMode},
};
use super::{Catalog, Error, InitialEnrollment, PromptLaunch};

const RESULT_CAPACITY: usize = 8;
const RESULT_WINDOW: Duration = Duration::from_secs(60);
const REPORT_WINDOW: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Eq, PartialEq)]
struct Owner {
    principal: PrincipalId,
    logon: u64,
    session: u32,
}

impl Owner {
    fn from_launch(caller: &LaunchIdentity) -> Self {
        let execution = caller.execution();
        Self {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        }
    }
}

#[derive(Clone, Copy)]
struct Ticket {
    id: RequestId,
    owner: Owner,
    target: Target,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Target {
    Inventory,
    Enrollment(VaultId),
    Recovery(VaultId, [u8; 16]),
    RecoveryStatus(VaultId, [u8; 16]),
    Restore(RestoreScope),
    RestoreDeleted(DeletedRestoreScope),
    Delete(DeleteScope),
    Import(import::Kind, VaultId, [u8; 16]),
    ImportStatus(import::Kind, VaultId, [u8; 16], bool, Option<[u8; 32]>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Inventory(inventory::State),
    Enrollment(State),
    Enrolled(RecipientIdentity),
    Recovery(recovery::State),
    Recovered(recovery::State, RecipientIdentity),
    Restore(restore::State),
    Delete(delete::State),
    Import(import::Kind, import::State),
}

pub(in crate::host::broker) enum EnrollmentPublication {
    Initial(RecipientIdentity),
    Replacement(RecipientIdentity),
}

enum Attempt {
    Enrollment(EnrollmentAttempt),
    Recovery(RecoveryAttempt),
    DocumentChange(AuthenticationAttempt, Arc<AtomicBool>),
    Setup(
        SetupAttempt,
        Option<Arc<Mutex<Option<import::FolderVerification>>>>,
    ),
}

struct Job {
    ticket: Ticket,
    attempt: Attempt,
    worker: JoinHandle<Status>,
}

struct Completed {
    ticket: Ticket,
    state: Status,
    expires: Instant,
}

struct InventoryJob {
    ticket: Ticket,
    cancelled: Arc<AtomicBool>,
    worker: JoinHandle<(inventory::State, Option<String>)>,
}

struct InventoryCompletion {
    completed: Completed,
    report: Option<String>,
}

pub(in crate::host) struct Manager {
    catalog: Arc<Catalog>,
    profile: ProfileId,
    image: PathBuf,
    workspace: PathBuf,
    pending: Option<Job>,
    completed: VecDeque<Completed>,
    pending_inventory: Option<InventoryJob>,
    completed_inventory: Option<InventoryCompletion>,
    sharing: sharing::manager::Manager,
}

impl Manager {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(in crate::host::broker) fn replace_catalog(&mut self, catalog: Arc<Catalog>) {
        self.catalog = catalog;
    }

    pub(in crate::host) fn new(
        catalog: Arc<Catalog>,
        profile: ProfileId,
        image: PathBuf,
        workspace: PathBuf,
    ) -> Self {
        Self {
            catalog,
            profile,
            image,
            workspace,
            pending: None,
            completed: VecDeque::with_capacity(RESULT_CAPACITY),
            pending_inventory: None,
            completed_inventory: None,
            sharing: sharing::manager::Manager::default(),
        }
    }

    pub(in crate::host::broker) fn collect(
        &mut self,
        authority: &Coordinator,
    ) -> Option<EnrollmentPublication> {
        self.sharing.collect();
        let now = Instant::now();
        self.completed_inventory
            .take_if(|entry| now >= entry.completed.expires);
        if let Some(job) = self
            .pending_inventory
            .take_if(|job| job.worker.is_finished())
        {
            let (state, report) = job
                .worker
                .join()
                .unwrap_or((inventory::State::Failed, None));
            let expiry = if report.is_some() {
                REPORT_WINDOW
            } else {
                RESULT_WINDOW
            };
            self.completed_inventory = Some(InventoryCompletion {
                completed: Completed {
                    ticket: job.ticket,
                    state: Status::Inventory(state),
                    expires: now + expiry,
                },
                report,
            });
        }
        self.completed.retain(|entry| now < entry.expires);
        let job = self.pending.take_if(|job| job.worker.is_finished())?;
        let state = job.worker.join().unwrap_or(match job.ticket.target {
            Target::Inventory => Status::Inventory(inventory::State::Failed),
            Target::Enrollment(_) => Status::Enrollment(State::Unconfirmed),
            Target::Recovery(..) | Target::RecoveryStatus(..) => {
                Status::Recovery(recovery::State::Unconfirmed)
            }
            Target::Restore(_) | Target::RestoreDeleted(_) => {
                Status::Restore(restore::State::Unconfirmed)
            }
            Target::Delete(_) => Status::Delete(delete::State::Unconfirmed),
            Target::Import(kind, ..) | Target::ImportStatus(kind, ..) => {
                Status::Import(kind, import::State::Unconfirmed)
            }
        });
        let _ = match job.attempt {
            Attempt::Enrollment(attempt) => authority.cancel_enrollment(attempt),
            Attempt::Recovery(attempt) => authority.cancel_recovery(attempt),
            Attempt::DocumentChange(attempt, _) => {
                authority.revoke(attempt.session, RevokeReason::VerificationFailed)
            }
            Attempt::Setup(attempt, _) => authority.cancel_setup(attempt),
        };
        let (state, publication) = match state {
            Status::Enrolled(recipient) => {
                let publication = match job.ticket.target {
                    Target::Enrollment(vault)
                        if recipient.vault == vault
                            && recipient.principal == job.ticket.owner.principal =>
                    {
                        let scope = (recipient.principal, vault);
                        let matches_policy = match self.catalog.shared_enrollments.get(&scope) {
                            Some(remote) => remote.identity == recipient,
                            None => {
                                self.catalog.local_enrollment_roots.get(&scope)
                                    == Some(&recipient.record_id)
                            }
                        };
                        matches_policy.then_some(EnrollmentPublication::Initial(recipient))
                    }
                    _ => None,
                };
                (
                    Status::Enrollment(State::Committed(recipient.record_id)),
                    publication,
                )
            }
            Status::Recovered(state, recipient) => (
                Status::Recovery(state),
                Some(EnrollmentPublication::Replacement(recipient)),
            ),
            state => (state, None),
        };
        if self.completed.len() == RESULT_CAPACITY {
            self.completed.pop_front();
        }
        self.completed.push_back(Completed {
            ticket: job.ticket,
            state,
            expires: now + RESULT_WINDOW,
        });
        publication
    }

    pub(in crate::host::broker) fn handle(
        &mut self,
        authority: Arc<Coordinator>,
        settings: &Configuration,
        id: RequestId,
        request: Request,
        caller: LaunchIdentity,
    ) -> Result<State, Refusal> {
        let execution = caller.execution();
        let owner = Owner {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        };
        let association_status = |vault, state| match state {
            State::Committed(record)
                if settings
                    .enrollments
                    .get(&(owner.principal, vault))
                    .is_some_and(|enrollment| enrollment.credential == record) =>
            {
                State::ReadyToAssociate(record)
            }
            state => state,
        };
        let vault = match request {
            Request::Status(ticket) => {
                return match self.status(owner, ticket) {
                    Some((Target::Enrollment(vault), Status::Enrollment(state))) => {
                        Ok(association_status(vault, state))
                    }
                    _ => Err(Refusal::Denied),
                };
            }
            Request::Start(vault) => vault,
            Request::StartShared(vault) => {
                if !self
                    .catalog
                    .shared_enrollments
                    .contains_key(&(owner.principal, vault))
                {
                    return Err(Refusal::Denied);
                }
                vault
            }
        };
        if let Some((previous, status)) = self.status(owner, id) {
            return match (previous, status) {
                (Target::Enrollment(previous), Status::Enrollment(state)) if previous == vault => {
                    Ok(association_status(vault, state))
                }
                _ => Err(Refusal::Denied),
            };
        }
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        let profile = self.profile;
        let image = self.image.clone();
        let workspace = self.workspace.clone();
        let catalog = Arc::clone(&self.catalog);
        let prompt = PromptLaunch {
            profile,
            executable: &image,
            workspace_parent: &workspace,
        };
        InitialEnrollment::from_catalog(&catalog, &caller, vault, prompt).ok_or(Refusal::Denied)?;
        let expires = authority.now().saturating_add(INITIAL_ENROLLMENT_MS);
        let (attempt, cancellation) = authority
            .begin_enrollment(expires, execution, vault)
            .map_err(|error| match error {
                coordinator::Error::Denied(_) => Refusal::Denied,
                _ => Refusal::Unavailable,
            })?;
        let worker_authority = Arc::clone(&authority);
        let worker = thread::Builder::new()
            .name("mexasafe-key-enrollment".into())
            .spawn(move || {
                let prompt = PromptLaunch {
                    profile,
                    executable: &image,
                    workspace_parent: &workspace,
                };
                let Some(operation) =
                    InitialEnrollment::from_catalog(&catalog, &caller, vault, prompt)
                else {
                    return Status::Enrollment(State::Failed);
                };
                match operation.run_admitted(
                    &worker_authority,
                    &caller,
                    attempt,
                    cancellation,
                    expires,
                ) {
                    Ok(Some(recipient)) => Status::Enrolled(recipient),
                    Err(
                        Error::Ledger(ledger::Error::DurabilityUnknown(_))
                        | Error::RemoteUnconfirmed,
                    ) => Status::Enrollment(State::Unconfirmed),
                    Ok(None) => Status::Enrollment(State::Failed),
                    Err(error) => {
                        use crate::ipc::windows::endpoint::{
                            Error as PipeError, prompt::Error as PromptError,
                        };
                        use crate::isolation::windows::Error as IsolationError;
                        let reason = match error {
                            Error::Interactive(reason) => format!("interactive-{reason:?}"),
                            Error::LedgerOpen(_) => "ledger-open".into(),
                            Error::Ledger(_) => "ledger-commit".into(),
                            Error::Relay(_) => "approval-cancellation-relay".into(),
                            Error::Isolation(IsolationError::Windows(error)) => {
                                format!(
                                    "prompt-isolation-win32-{}",
                                    error.raw_os_error().unwrap_or(0)
                                )
                            }
                            Error::Isolation(error) => format!("prompt-isolation-{error:?}"),
                            Error::Exchange(PromptError::ApprovalEnded) => {
                                "prompt-approval-ended".into()
                            }
                            Error::Exchange(PromptError::Pipe(PipeError::Deadline)) => {
                                "prompt-timed-out".into()
                            }
                            Error::Exchange(PromptError::Pipe(PipeError::Closed)) => {
                                "prompt-pipe-closed".into()
                            }
                            Error::Exchange(PromptError::Pipe(PipeError::Io(error))) => {
                                format!("prompt-pipe-win32-{}", error.raw_os_error().unwrap_or(0))
                            }
                            Error::Exchange(PromptError::Frame(error)) => {
                                format!("prompt-frame-{error:?}")
                            }
                            Error::Exchange(PromptError::Attestation(_)) => {
                                "prompt-attestation-rejected".into()
                            }
                            Error::Exchange(PromptError::Enrollment(_)) => {
                                "prompt-enrollment-proof-rejected".into()
                            }
                            Error::Exchange(_) => "prompt-exchange".into(),
                            error => error
                                .shared_audit_reason()
                                .unwrap_or_else(|| "enrollment-unavailable".into()),
                        };
                        crate::host::audit_events::publish_enrollment_failure(vault, &reason);
                        Status::Enrollment(State::Failed)
                    }
                }
            })
            .map_err(|_| {
                let _ = authority.cancel_enrollment(attempt);
                Refusal::Unavailable
            })?;
        self.pending = Some(Job {
            ticket: Ticket {
                id,
                target: Target::Enrollment(vault),
                owner,
            },
            attempt: Attempt::Enrollment(attempt),
            worker,
        });
        Ok(State::Pending(id))
    }

    pub(in crate::host::broker) fn handle_recovery(
        &mut self,
        authority: Arc<Coordinator>,
        id: RequestId,
        request: recovery::Request<'_>,
        caller: LaunchIdentity,
    ) -> Result<recovery::State, Refusal> {
        let execution = caller.execution();
        let owner = Owner {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        };
        let (vault, lost, start) = match request {
            recovery::Request::Status(ticket) | recovery::Request::DetailedStatus(ticket) => {
                return match self.status(owner, ticket) {
                    Some((_, Status::Recovery(state))) => {
                        Ok(if matches!(request, recovery::Request::DetailedStatus(_)) {
                            state
                        } else {
                            state.legacy_status()
                        })
                    }
                    _ => Err(Refusal::Denied),
                };
            }
            recovery::Request::ConfirmedStart(start) => (start.vault, start.lost, Some(start)),
            recovery::Request::Inspect { vault, lost } => (vault, lost, None),
        };
        let target = if start.is_some() {
            Target::Recovery(vault, lost)
        } else {
            Target::RecoveryStatus(vault, lost)
        };
        if let Some((previous, status)) = self.status(owner, id) {
            return match status {
                Status::Recovery(state) if previous == target => Ok(state.legacy_status()),
                _ => Err(Refusal::Denied),
            };
        }
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        if execution.profile == self.profile {
            return Err(Refusal::Denied);
        }
        let expires = authority.now().saturating_add(super::super::APPROVAL_MS);
        let (root, resolved) =
            self.catalog
                .recovery_scope(&authority, execution.principal, vault, lost);
        // An inspection reports on the credential the caller named.
        let lost = if start.is_some() { resolved } else { lost };
        let (attempt, cancellation) = authority
            .begin_descendant_recovery(expires, execution, vault, root, lost)
            .map_err(|error| match error {
                coordinator::Error::Denied(_) => Refusal::Denied,
                _ => Refusal::Unavailable,
            })?;
        let material = start.map(|start| Material::Submitted {
            package: *start.package,
            key: PackageKey::from_offline_material(Zeroizing::new(*start.unlock_key)),
        });
        let profile = self.profile;
        let image = self.image.clone();
        let workspace = self.workspace.clone();
        let catalog = Arc::clone(&self.catalog);
        let worker_authority = Arc::clone(&authority);
        let worker = thread::Builder::new()
            .name("mexasafe-key-recovery".into())
            .spawn(move || {
                let Some(material) = material else {
                    let status = InteractiveSession::observe_operator(&caller).ok().and_then(
                        |interactive| {
                            let status = catalog
                                .inspect_recovery(&worker_authority, attempt, execution)
                                .ok()?;
                            interactive.require_current().ok()?;
                            Some(status)
                        },
                    );
                    let state = match status {
                        Some(RecoveryStatus::Unrevoked) => recovery::State::Unrevoked,
                        Some(RecoveryStatus::Locked) => recovery::State::Locked,
                        Some(RecoveryStatus::Replaced(record)) => {
                            recovery::State::ReplacementRecord(record)
                        }
                        None => recovery::State::Unconfirmed,
                    };
                    return recovery_completion(&catalog, attempt, state);
                };
                let operation = Recovery {
                    catalog: &catalog,
                    prompt: PromptLaunch {
                        profile,
                        executable: &image,
                        workspace_parent: &workspace,
                    },
                };
                let state = match operation.run_admitted(
                    &worker_authority,
                    &caller,
                    material,
                    attempt,
                    cancellation,
                    expires,
                ) {
                    Ok(Outcome::Replaced) => recovery::State::Replaced,
                    Ok(Outcome::Declined) => recovery::State::Declined,
                    Err(
                        workflow::Error::Ledger(ledger::Error::DurabilityUnknown(_))
                        | workflow::Error::AfterLock(workflow::ReplacementError::Ledger(
                            ledger::Error::DurabilityUnknown(_) | ledger::Error::AlreadyReplaced,
                        )),
                    ) => recovery::State::Unconfirmed,
                    Err(workflow::Error::Media(recovery_media::Error::Envelope(_))) => {
                        recovery::State::MaterialRejected
                    }
                    Err(workflow::Error::UnsupportedKeyApi) => recovery::State::UnsupportedKeyApi,
                    Err(workflow::Error::AfterLock(_)) => recovery::State::ReplacementInterrupted,
                    Err(_) => recovery::State::Failed,
                };
                recovery_completion(&catalog, attempt, state)
            })
            .map_err(|_| {
                let _ = authority.cancel_recovery(attempt);
                Refusal::Unavailable
            })?;
        self.pending = Some(Job {
            ticket: Ticket { id, owner, target },
            attempt: Attempt::Recovery(attempt),
            worker,
        });
        Ok(recovery::State::Pending(id))
    }

    pub(in crate::host::broker) fn handle_import(
        &mut self,
        authority: Arc<Coordinator>,
        id: RequestId,
        kind: import::Kind,
        request: import::Request<'_>,
        caller: LaunchIdentity,
        #[cfg(test)] software_authenticator: Option<
            Arc<Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>>,
        >,
    ) -> Result<import::State, Refusal> {
        let execution = caller.execution();
        let owner = Owner {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        };
        let progress = matches!(request, import::Request::InspectFolderProgress { .. });
        let review_path = match request {
            import::Request::ReviewFolderInventory { path, .. } if kind == import::Kind::Folder => {
                Some(path)
            }
            import::Request::ReviewFolderInventory { .. } => return Err(Refusal::Denied),
            _ => None,
        };
        let (vault, collection, start, reviewed_inventory) = match request {
            import::Request::Status(ticket) | import::Request::FolderVerificationStatus(ticket) => {
                if matches!(request, import::Request::FolderVerificationStatus(_))
                    && kind == import::Kind::Folder
                    && let Some(Job {
                        attempt: Attempt::Setup(attempt, Some(progress)),
                        ..
                    }) = self
                        .pending
                        .as_ref()
                        .filter(|job| job.ticket.id == ticket && job.ticket.owner == owner)
                    && authority.require_setup(*attempt, execution).is_ok()
                    && let Ok(progress) = progress.lock()
                    && let Some(progress) = *progress
                {
                    return Ok(import::State::FolderVerifying(progress));
                }
                return match self.status(owner, ticket) {
                    Some((_, Status::Import(previous, state))) if previous == kind => Ok(state),
                    _ => Err(Refusal::Denied),
                };
            }
            import::Request::Start(start) => (start.vault, start.collection, Some(start), None),
            import::Request::StartReviewedFolder { start, fingerprint }
                if kind == import::Kind::Folder =>
            {
                (
                    start.vault,
                    start.collection,
                    Some(start),
                    Some(fingerprint),
                )
            }
            import::Request::StartReviewedFolder { .. } => return Err(Refusal::Denied),
            import::Request::Inspect { vault, collection }
            | import::Request::InspectFolderProgress { vault, collection }
            | import::Request::ReviewFolderInventory {
                vault, collection, ..
            } => (vault, collection, None, None),
        };
        let target = if start.is_some() {
            Target::Import(kind, vault, collection)
        } else {
            Target::ImportStatus(
                kind,
                vault,
                collection,
                progress,
                review_path.map(|path| Sha256::digest(path.as_bytes()).into()),
            )
        };
        if let Some((previous, status)) = self.status(owner, id) {
            return match status {
                Status::Import(_, state) if previous == target => Ok(state),
                _ => Err(Refusal::Denied),
            };
        }
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        if execution.profile == self.profile {
            return Err(Refusal::Denied);
        }
        let scope = match kind {
            import::Kind::Document => self
                .catalog
                .first_import(execution.principal, vault, collection)
                .map(|configured| configured.scope()),
            import::Kind::DedicatedRoot => self
                .catalog
                .first_import(execution.principal, vault, collection)
                .and_then(|configured| configured.empty_root_scope().ok()),
            import::Kind::Sqlite => self
                .catalog
                .database_setup(execution.principal, vault, collection)
                .map(|configured| configured.scope()),
            import::Kind::Postgres => self
                .catalog
                .server_setup(
                    execution.principal,
                    vault,
                    collection,
                    crate::databases::server_setup::Engine::Postgres,
                )
                .map(|configured| configured.scope()),
            import::Kind::SqlServer => self
                .catalog
                .server_setup(
                    execution.principal,
                    vault,
                    collection,
                    crate::databases::server_setup::Engine::SqlServer,
                )
                .map(|configured| configured.scope()),
            import::Kind::Folder => self
                .catalog
                .folder_migration(execution.principal, vault, collection)
                .map(|configured| configured.scope),
        }
        .ok_or(Refusal::Denied)?;
        let expires = authority.now().saturating_add(super::super::APPROVAL_MS);
        let admitted = match kind {
            import::Kind::Sqlite | import::Kind::Postgres | import::Kind::SqlServer => {
                authority.begin_database_setup(expires, execution, scope)
            }
            import::Kind::Document | import::Kind::Folder | import::Kind::DedicatedRoot => {
                authority.begin_setup(expires, execution, scope)
            }
        };
        let (attempt, cancellation) = admitted.map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
        let submitted = start.map(|start| SubmittedImport {
            path: start.source.into(),
            encrypted_package: *start.package,
            key: PackageKey::from_offline_material(Zeroizing::new(*start.unlock_key)),
            reviewed_inventory,
        });
        let profile = self.profile;
        let image = self.image.clone();
        let workspace = self.workspace.clone();
        let catalog = Arc::clone(&self.catalog);
        let worker_authority = Arc::clone(&authority);
        let review_path = review_path.map(str::to_owned);
        let folder_progress = (kind == import::Kind::Folder && submitted.is_some())
            .then(|| Arc::new(Mutex::new(None)));
        let worker_progress = folder_progress.clone();
        let worker = thread::Builder::new()
            .name("mexasafe-collection-setup".into())
            .spawn(move || {
                let Some(submitted) = submitted else {
                    let status = caller
                        .with_operator(|| InteractiveSession::observe(execution.windows_session))
                        .ok()
                        .and_then(Result::ok)
                        .and_then(|interactive| {
                            let status = match kind {
                                import::Kind::Document
                                | import::Kind::Sqlite
                                | import::Kind::Postgres
                                | import::Kind::SqlServer => {
                                    let receipt = match kind {
                                        import::Kind::Sqlite => catalog.inspect_database_setup(
                                            &worker_authority,
                                            attempt,
                                            execution,
                                        ),
                                        import::Kind::Postgres => catalog.inspect_server_setup(
                                            &worker_authority,
                                            attempt,
                                            execution,
                                            crate::databases::server_setup::Engine::Postgres,
                                        ),
                                        import::Kind::SqlServer => catalog.inspect_server_setup(
                                            &worker_authority,
                                            attempt,
                                            execution,
                                            crate::databases::server_setup::Engine::SqlServer,
                                        ),
                                        import::Kind::Document => catalog.inspect_first_import(
                                            &worker_authority,
                                            attempt,
                                            execution,
                                        ),
                                        import::Kind::Folder | import::Kind::DedicatedRoot => {
                                            return None;
                                        }
                                    }
                                    .ok()?;
                                    match receipt {
                                        CollectionImportStatus::NoSetupRecord => {
                                            import::State::NoSetupRecord
                                        }
                                        CollectionImportStatus::RetryRequired => {
                                            import::State::RetryRequired
                                        }
                                        CollectionImportStatus::Committed(version) => {
                                            import::State::Committed(version.0)
                                        }
                                    }
                                }
                                import::Kind::DedicatedRoot => match catalog
                                    .inspect_dedicated_root(&worker_authority, attempt, execution)
                                    .ok()?
                                {
                                    FolderMigrationStatus::NoCheckpoint => {
                                        import::State::NoSetupRecord
                                    }
                                    FolderMigrationStatus::RetryRequired
                                    | FolderMigrationStatus::StagedVerified => {
                                        import::State::RetryRequired
                                    }
                                    FolderMigrationStatus::Published(root) => {
                                        import::State::Committed(root.revision)
                                    }
                                },
                                import::Kind::Folder => match catalog
                                    .inspect_folder_migration(&worker_authority, attempt, execution)
                                    .ok()?
                                {
                                    FolderMigrationStatus::NoCheckpoint => {
                                        import::State::NoSetupRecord
                                    }
                                    _ if review_path.is_some() => {
                                        let path = review_path.as_deref()?;
                                        let current = || {
                                            worker_authority
                                                .require_setup(attempt, execution)
                                                .is_ok()
                                                && interactive.require_current().is_ok()
                                        };
                                        let source = caller.migration_source(path).ok()?;
                                        let inventory = source.rescan(&current).ok()?;
                                        if !caller.with_operator(current).ok()? {
                                            return None;
                                        }
                                        import::State::FolderInventory(import::FolderInventory {
                                            entries: u32::try_from(inventory.entry_count()).ok()?,
                                            bytes: inventory.total_bytes(),
                                            matches_approved: inventory
                                                .matches_fingerprint(attempt.scope().inventory),
                                        })
                                    }
                                    FolderMigrationStatus::StagedVerified if progress => {
                                        import::State::FolderStagedVerified
                                    }
                                    FolderMigrationStatus::RetryRequired
                                    | FolderMigrationStatus::StagedVerified => {
                                        import::State::RetryRequired
                                    }
                                    FolderMigrationStatus::Published(root) => {
                                        import::State::Committed(root.revision)
                                    }
                                },
                            };
                            caller
                                .with_operator(|| interactive.require_current())
                                .ok()?
                                .ok()?;
                            Some(status)
                        });
                    return Status::Import(kind, status.unwrap_or(import::State::Unconfirmed));
                };
                let prompt = PromptLaunch {
                    profile,
                    executable: &image,
                    workspace_parent: &workspace,
                };
                let pending = PendingSetup {
                    authorization: SetupAuthorization {
                        authority: &worker_authority,
                        attempt,
                        execution,
                    },
                    cancellation,
                    expires,
                };
                let result = match kind {
                    import::Kind::Document => FirstImport {
                        catalog: &catalog,
                        prompt,
                        #[cfg(test)]
                        software_authenticator: software_authenticator.as_deref(),
                    }
                    .run_submitted(&caller, pending, submitted)
                    .map(|version| version.map(|saved| saved.version.0)),
                    import::Kind::DedicatedRoot => FirstImport {
                        catalog: &catalog,
                        prompt,
                        #[cfg(test)]
                        software_authenticator: software_authenticator.as_deref(),
                    }
                    .run_dedicated_root(&caller, pending, submitted)
                    .map(|head| head.map(|root| root.root.revision)),
                    import::Kind::Sqlite | import::Kind::Postgres | import::Kind::SqlServer => {
                        DatabaseSetup {
                            catalog: &catalog,
                            prompt,
                        }
                        .run_submitted(&caller, pending, submitted, kind)
                        .map(|version| version.map(|receipt| receipt.0))
                    }
                    import::Kind::Folder => {
                        let Some(progress) = worker_progress else {
                            return Status::Import(kind, import::State::Failed);
                        };
                        FolderMigration {
                            catalog: &catalog,
                            prompt,
                            progress: &progress,
                            #[cfg(test)]
                            software_authenticator: software_authenticator.as_deref(),
                        }
                        .run_submitted(&caller, pending, submitted)
                        .map(|head| head.map(|root| root.root.revision))
                    }
                };
                #[cfg(test)]
                if software_authenticator.is_some()
                    && let Err(error) = &result
                {
                    crate::host::audit_events::record_office_fixture_stage(
                        attempt.session().0,
                        &format!("fixture import failed: {error:?}"),
                    );
                }
                let state = match result {
                    Ok(Some(receipt)) => import::State::Committed(receipt),
                    Ok(None) => import::State::Declined,
                    Err(setup::Error::Package(_))
                        if matches!(
                            kind,
                            import::Kind::Document
                                | import::Kind::Folder
                                | import::Kind::DedicatedRoot
                        ) =>
                    {
                        import::State::RecoveryMaterialRejected
                    }
                    Err(setup::Error::FolderSourceChanged) => import::State::FolderSourceChanged,
                    Err(
                        setup::Error::Migration(StageError::Preflight(error))
                        | setup::Error::DedicatedRoot(StageError::Preflight(error)),
                    ) => match error {
                        PreflightError::InsufficientSpace { .. } => {
                            import::State::FolderCapacityBlocked(import::FolderCapacity::DiskSpace)
                        }
                        PreflightError::Storage(sqlite::Error::QuotaExceeded(_)) => {
                            import::State::FolderCapacityBlocked(import::FolderCapacity::Quota)
                        }
                        PreflightError::SpaceProbe(_) => {
                            import::State::FolderCapacityBlocked(import::FolderCapacity::Unknown)
                        }
                        PreflightError::RecoveryIdentity
                        | PreflightError::RecoveryEnvelope(_)
                        | PreflightError::RecoveryVerification(_) => {
                            import::State::RecoveryMaterialRejected
                        }
                        PreflightError::Storage(sqlite::Error::DurabilityUnknown(_)) => {
                            import::State::Unconfirmed
                        }
                        _ => import::State::Failed,
                    },
                    Err(
                        setup::Error::Import(
                            provision::Error::Ledger(ledger::Error::DurabilityUnknown(_))
                            | provision::Error::Storage(sqlite::Error::DurabilityUnknown(_)),
                        )
                        | setup::Error::Migration(
                            StageError::Ledger(ledger::Error::DurabilityUnknown(_))
                            | StageError::Storage(sqlite::Error::DurabilityUnknown(_)),
                        )
                        | setup::Error::DedicatedRoot(
                            StageError::Ledger(ledger::Error::DurabilityUnknown(_))
                            | StageError::Storage(sqlite::Error::DurabilityUnknown(_)),
                        )
                        | setup::Error::Ledger(ledger::Error::DurabilityUnknown(_)),
                    ) => import::State::Unconfirmed,
                    Err(_) => import::State::Failed,
                };
                Status::Import(kind, state)
            })
            .map_err(|_| {
                let _ = authority.cancel_setup(attempt);
                Refusal::Unavailable
            })?;
        self.pending = Some(Job {
            ticket: Ticket { id, owner, target },
            attempt: Attempt::Setup(attempt, folder_progress),
            worker,
        });
        Ok(import::State::Pending(id))
    }

    pub(in crate::host::broker) fn handle_restore(
        &mut self,
        authority: Arc<Coordinator>,
        settings: &Configuration,
        id: RequestId,
        request: restore::Request,
        caller: LaunchIdentity,
    ) -> Result<restore::State, Refusal> {
        let owner = Owner::from_launch(&caller);
        let (mode, target) = match request {
            restore::Request::Status(ticket) => {
                return match self.status(owner, ticket) {
                    Some((
                        Target::Restore(_) | Target::RestoreDeleted(_),
                        Status::Restore(state),
                    )) => Ok(state),
                    _ => Err(Refusal::Denied),
                };
            }
            restore::Request::VaultStatus { vault, ticket } => {
                let cached = match self.status(owner, ticket) {
                    Some((Target::Restore(scope), Status::Restore(state)))
                        if scope.vault == vault =>
                    {
                        Some(state)
                    }
                    Some((Target::RestoreDeleted(scope), Status::Restore(state)))
                        if scope.vault == vault =>
                    {
                        Some(state)
                    }
                    _ => None,
                };
                if let Some(state) = cached.filter(|state| *state != restore::State::Unconfirmed) {
                    return Ok(state);
                }
                return self
                    .durable_change_status(settings, &caller, vault, ticket, false)?
                    .map(|(_, state)| state)
                    .or(cached)
                    .ok_or(Refusal::Denied);
            }
            restore::Request::Start(start) => {
                let scope = RestoreScope {
                    vault: start.vault,
                    resource: start.resource,
                    retained: start.retained,
                    current: start.current,
                };
                (RestoreMode::Existing(scope), Target::Restore(scope))
            }
            restore::Request::StartDeleted(start) => {
                let scope = DeletedRestoreScope {
                    vault: start.vault,
                    resource: start.resource,
                    retained: start.retained,
                    removed: start.removed,
                };
                (RestoreMode::Deleted(scope), Target::RestoreDeleted(scope))
            }
        };
        if let Some((previous, state)) = self.status(owner, id) {
            return match state {
                Status::Restore(state) if previous == target => Ok(state),
                _ => Err(Refusal::Denied),
            };
        }
        let change = DocumentChange::Restore(mode);
        let vault = match mode {
            RestoreMode::Existing(scope) => scope.vault,
            RestoreMode::Deleted(scope) => scope.vault,
        };
        if let Some((binding, state)) =
            self.durable_change_status(settings, &caller, vault, id, false)?
        {
            return (binding == change.receipt(id, binding.owner))
                .then_some(state)
                .ok_or(Refusal::Denied);
        }
        self.start_document_change(authority, settings, id, change, caller)?;
        Ok(restore::State::Pending(id))
    }

    pub(in crate::host::broker) fn handle_delete(
        &mut self,
        authority: Arc<Coordinator>,
        settings: &Configuration,
        id: RequestId,
        request: delete::Request,
        caller: LaunchIdentity,
    ) -> Result<delete::State, Refusal> {
        let owner = Owner::from_launch(&caller);
        let start = match request {
            delete::Request::Status(ticket) => {
                return match self.status(owner, ticket) {
                    Some((Target::Delete(_), Status::Delete(state))) => Ok(state),
                    _ => Err(Refusal::Denied),
                };
            }
            delete::Request::VaultStatus { vault, ticket } => {
                let cached = match self.status(owner, ticket) {
                    Some((Target::Delete(scope), Status::Delete(state)))
                        if scope.vault == vault =>
                    {
                        Some(state)
                    }
                    _ => None,
                };
                if let Some(state) = cached.filter(|state| *state != delete::State::Unconfirmed) {
                    return Ok(state);
                }
                return self
                    .durable_change_status(settings, &caller, vault, ticket, true)?
                    .map(|(_, state)| state)
                    .or(cached)
                    .ok_or(Refusal::Denied);
            }
            delete::Request::Start(start) => start,
        };
        let scope = DeleteScope {
            vault: start.vault,
            resource: start.resource,
            current: start.current,
        };
        if let Some((previous, state)) = self.status(owner, id) {
            return match state {
                Status::Delete(state) if previous == Target::Delete(scope) => Ok(state),
                _ => Err(Refusal::Denied),
            };
        }
        let change = DocumentChange::Delete(scope);
        if let Some((binding, state)) =
            self.durable_change_status(settings, &caller, scope.vault, id, true)?
        {
            return (binding == change.receipt(id, binding.owner))
                .then_some(state)
                .ok_or(Refusal::Denied);
        }
        self.start_document_change(authority, settings, id, change, caller)?;
        Ok(delete::State::Pending(id))
    }

    fn durable_change_status(
        &self,
        settings: &Configuration,
        caller: &LaunchIdentity,
        vault: VaultId,
        ticket: RequestId,
        deletion: bool,
    ) -> Result<Option<(ChangeReceipt, restore::State)>, Refusal> {
        let owner = Owner::from_launch(caller);
        if !settings.enrollments.contains_key(&(owner.principal, vault)) {
            return Err(Refusal::Denied);
        }
        // Observe as the caller, like the other broker paths; the service's
        // own observation refused every restore in a Hyper-V enhanced session.
        let interactive =
            InteractiveSession::observe_operator(caller).map_err(|_| Refusal::Denied)?;
        let result = self.catalog.change_receipt(
            vault,
            ticket,
            ReceiptOwner {
                principal: owner.principal,
                logon: owner.logon,
                windows_session: owner.session,
                logon_started: interactive.logon_started(),
            },
            deletion,
        );
        interactive.require_current().map_err(|_| Refusal::Denied)?;
        result
    }

    fn start_document_change(
        &mut self,
        authority: Arc<Coordinator>,
        settings: &Configuration,
        id: RequestId,
        change: DocumentChange,
        caller: LaunchIdentity,
    ) -> Result<(), Refusal> {
        let execution = caller.execution();
        let owner = Owner::from_launch(&caller);
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        if execution.profile == self.profile {
            return Err(Refusal::Denied);
        }
        let provider = settings.export.clone().ok_or(Refusal::Unavailable)?;
        let (vault, resource, operation, target) = match change {
            DocumentChange::Restore(RestoreMode::Existing(scope)) => (
                scope.vault,
                scope.resource,
                Operation::Restore,
                Target::Restore(scope),
            ),
            DocumentChange::Restore(RestoreMode::Deleted(scope)) => (
                scope.vault,
                scope.resource,
                Operation::Restore,
                Target::RestoreDeleted(scope),
            ),
            DocumentChange::Delete(scope) => (
                scope.vault,
                scope.resource,
                Operation::Delete,
                Target::Delete(scope),
            ),
        };
        let enrollment = settings
            .enrollments
            .get(&(execution.principal, vault))
            .ok_or(Refusal::Denied)?;
        let interactive =
            InteractiveSession::observe_operator(&caller).map_err(|_| Refusal::Denied)?;
        interactive.require_current().map_err(|_| Refusal::Denied)?;
        let deadline = authority.now().saturating_add(super::super::APPROVAL_MS);
        let intent = ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![operation],
            credential: enrollment.credential,
            presence_profile: enrollment.presence,
            expires_at: deadline,
        };
        let attempt = match change {
            DocumentChange::Restore(RestoreMode::Existing(scope)) => {
                authority.begin_restore_authentication(deadline, intent.clone(), scope)
            }
            DocumentChange::Restore(RestoreMode::Deleted(scope)) => {
                authority.begin_deleted_restore_authentication(deadline, intent.clone(), scope)
            }
            DocumentChange::Delete(scope) => {
                authority.begin_delete_authentication(deadline, intent.clone(), scope)
            }
        }
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
        let worker = (|| {
            let canceled = authority
                .watch_document_change_cancel(attempt, execution)
                .map_err(|_| Refusal::Unavailable)?;
            let cancellation = authority
                .watch_approval(attempt, execution)
                .map_err(|_| Refusal::Unavailable)?;
            let worker_flag = Arc::clone(&canceled);
            let worker_authority = Arc::clone(&authority);
            let worker = thread::Builder::new()
                .name("mexasafe-document-change".into())
                .spawn(move || {
                    let request = ApprovalRequest {
                        attempt,
                        deadline,
                        intent,
                        cancellation,
                        workspace_name: None,
                        resume_checkpoint: false,
                        protected_initial_prompt: false,
                        interactive,
                    };
                    let keep_running = || {
                        !worker_flag.load(Ordering::Acquire) && worker_authority.now() < deadline
                    };
                    match change {
                        DocumentChange::Restore(mode) => Status::Restore(provider.run_restore(
                            &worker_authority,
                            &caller,
                            request,
                            id,
                            mode,
                            keep_running,
                        )),
                        DocumentChange::Delete(_) => Status::Delete(provider.run_delete(
                            &worker_authority,
                            &caller,
                            request,
                            id,
                            keep_running,
                        )),
                    }
                })
                .map_err(|_| Refusal::Unavailable)?;
            Ok(Job {
                ticket: Ticket { id, owner, target },
                attempt: Attempt::DocumentChange(attempt, canceled),
                worker,
            })
        })();
        match worker {
            Ok(job) => {
                self.pending = Some(job);
                Ok(())
            }
            Err(error) => {
                let _ = authority.revoke(attempt.session, RevokeReason::VerificationFailed);
                Err(error)
            }
        }
    }

    pub(in crate::host::broker) fn handle_inventory(
        &mut self,
        id: RequestId,
        request: inventory::Request<'_>,
        caller: LaunchIdentity,
    ) -> Result<inventory::State, Refusal> {
        let execution = caller.execution();
        let owner = Owner {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        };
        let inventory_status = |status| match status {
            Some((Target::Inventory, Status::Inventory(state))) => Ok(state),
            _ => Err(Refusal::Denied),
        };
        let (path, review, summarize_blockers) = match request {
            inventory::Request::Start(path) => (path, false, false),
            inventory::Request::StartReview(path) => (path, true, false),
            inventory::Request::StartWithBlockers { path, permissions } => {
                (path, permissions, true)
            }
            inventory::Request::Status(ticket) => {
                return inventory_status(self.status(owner, ticket));
            }
        };
        if let Some(status) = self.status(owner, id) {
            return inventory_status(Some(status));
        }
        if self.pending_inventory.is_some() {
            return Err(Refusal::Unavailable);
        }
        if execution.profile == self.profile {
            return Err(Refusal::Denied);
        }
        let cancellation = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&cancellation);
        let deadline = Instant::now() + Duration::from_millis(super::super::APPROVAL_MS);
        let path = path.to_owned();
        let worker = thread::Builder::new()
            .name("mexasafe-folder-inventory".into())
            .spawn(move || {
                let Ok(Ok(interactive)) =
                    caller.with_operator(|| InteractiveSession::observe(execution.windows_session))
                else {
                    return (inventory::State::Failed, None);
                };
                // The scanner invokes this callback while impersonating the caller.
                let current = || {
                    !cancelled.load(Ordering::Acquire)
                        && Instant::now() < deadline
                        && interactive.require_current().is_ok()
                };
                let result =
                    caller.review_folder_inventory(&path, current, review, summarize_blockers);
                if !caller.with_operator(current).unwrap_or(false) {
                    return (inventory::State::Failed, None);
                }
                match result {
                    Ok((inventory, report)) => (
                        inventory::State::Ready(inventory::Summary {
                            fingerprint: inventory.fingerprint(),
                            entries: inventory.entry_count() as u32,
                            bytes: inventory.total_bytes(),
                        }),
                        report,
                    ),
                    Err(ImportSourceError::InventoryBlocked(counts)) => {
                        (inventory::State::BlockedWithCounts(counts), None)
                    }
                    Err(error) => (
                        error
                            .inventory_blocker()
                            .map_or(inventory::State::Failed, inventory::State::Blocked),
                        None,
                    ),
                }
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.pending_inventory = Some(InventoryJob {
            ticket: Ticket {
                id,
                owner,
                target: Target::Inventory,
            },
            cancelled: cancellation,
            worker,
        });
        Ok(inventory::State::Pending(id))
    }

    pub(in crate::host::broker) fn handle_share(
        &mut self,
        authority: Arc<Coordinator>,
        id: RequestId,
        request: share::Request,
        caller: LaunchIdentity,
    ) -> Result<share::State, Refusal> {
        let catalog = Arc::clone(&self.catalog);
        let profile = self.profile;
        let image = self.image.clone();
        let workspace = self.workspace.clone();
        self.sharing.handle(
            id,
            request,
            caller,
            |owner, invitation, change| {
                if change.is_some_and(crate::coordinator::ShareChange::protected) {
                    self.catalog.permits_protected_share(owner, invitation)
                } else if change.is_some_and(crate::coordinator::ShareChange::hosted) {
                    self.catalog.permits_hosted_removal(owner, invitation)
                } else {
                    self.catalog.permits_local_share(owner, invitation)
                }
            },
            move |(owner, owner_session), recipient, invitation, change, cancelled| {
                let prompt = PromptLaunch {
                    profile,
                    executable: &image,
                    workspace_parent: &workspace,
                };
                let owner = (&owner, owner_session);
                match (recipient, change) {
                    (Some((recipient, session)), None) => sharing::run_local(
                        &catalog,
                        prompt,
                        &authority,
                        owner,
                        (&recipient, session),
                        invitation,
                        cancelled,
                    ),
                    (None, Some(change)) => sharing::change(
                        &catalog, prompt, &authority, owner, invitation, change, cancelled,
                    ),
                    _ => Err(sharing::Error::Failed),
                }
            },
        )
    }

    pub(in crate::host::broker) fn inventory_report(
        &self,
        ticket: RequestId,
        caller: &LaunchIdentity,
    ) -> Result<&str, Refusal> {
        let execution = caller.execution();
        let owner = Owner {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        };
        let completion = self
            .completed_inventory
            .as_ref()
            .filter(|entry| {
                entry.completed.ticket.id == ticket
                    && entry.completed.ticket.owner == owner
                    && Instant::now() < entry.completed.expires
            })
            .ok_or(Refusal::Denied)?;
        completion.report.as_deref().ok_or(Refusal::Denied)
    }

    fn status(&self, owner: Owner, id: RequestId) -> Option<(Target, Status)> {
        let matches = |ticket: Ticket| ticket.owner == owner && ticket.id == id;
        if self
            .pending_inventory
            .as_ref()
            .is_some_and(|job| matches(job.ticket))
        {
            return Some((
                Target::Inventory,
                Status::Inventory(inventory::State::Pending(id)),
            ));
        }
        if let Some(job) = self.pending.as_ref().filter(|job| matches(job.ticket)) {
            let status = match job.ticket.target {
                Target::Inventory => Status::Inventory(inventory::State::Pending(id)),
                Target::Enrollment(_) => Status::Enrollment(State::Pending(id)),
                Target::Recovery(..) | Target::RecoveryStatus(..) => {
                    Status::Recovery(recovery::State::Pending(id))
                }
                Target::Restore(_) | Target::RestoreDeleted(_) => {
                    Status::Restore(restore::State::Pending(id))
                }
                Target::Delete(_) => Status::Delete(delete::State::Pending(id)),
                Target::Import(kind, ..) | Target::ImportStatus(kind, ..) => {
                    Status::Import(kind, import::State::Pending(id))
                }
            };
            return Some((job.ticket.target, status));
        }
        self.completed
            .iter()
            .chain(self.completed_inventory.iter().map(|item| &item.completed))
            .find(|entry| matches(entry.ticket))
            .map(|entry| (entry.ticket.target, entry.state))
    }

    pub(in crate::host::broker) fn cancel_pending(&mut self, scope: super::super::IntakeScope) {
        self.sharing.cancel(scope);
        if let Some(Job {
            ticket,
            attempt: Attempt::DocumentChange(_, canceled),
            ..
        }) = &self.pending
            && scope.matches(
                ticket.owner.principal,
                ticket.owner.logon,
                ticket.owner.session,
            )
        {
            canceled.store(true, Ordering::Release);
        }
    }

    pub(in crate::host::broker) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some(job) = self.pending_inventory {
            job.cancelled.store(true, Ordering::Release);
            await_worker(job.worker, deadline)?;
        }
        if let Some(job) = self.pending {
            await_worker(job.worker, deadline)?;
        }
        if let Some(worker) = self.sharing.take_worker() {
            await_worker(worker, deadline)?;
        }
        Ok(())
    }
}

fn await_worker<T>(worker: JoinHandle<T>, deadline: Instant) -> io::Result<()> {
    while !worker.is_finished() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
    let _ = worker.join();
    Ok(())
}

fn recovery_completion(
    catalog: &Catalog,
    attempt: RecoveryAttempt,
    state: recovery::State,
) -> Status {
    if matches!(
        state,
        recovery::State::Replaced | recovery::State::ReplacementRecord(_)
    ) && let Some(recipient) = catalog.recovered_local_enrollment(attempt)
    {
        let state = if state == recovery::State::Replaced {
            recovery::State::ReplacementRecord(recipient.record_id)
        } else {
            state
        };
        return Status::Recovered(state, recipient);
    }
    Status::Recovery(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn shared_enrollment_audit_distinguishes_trust_and_protocol_errors() {
        use crate::sharing::{
            ConnectError, SharedEnrollmentExchangeError, SharedHostOpenError, kerberos,
        };

        assert_eq!(
            Error::SharedHost(SharedHostOpenError::Host(ConnectError::WrongHost))
                .shared_audit_reason()
                .as_deref(),
            Some("shared-enrollment-host-pin")
        );
        assert_eq!(
            Error::SharedHost(SharedHostOpenError::Account(kerberos::Error::Native(
                windows_sys::Win32::Foundation::SEC_E_LOGON_DENIED,
            )))
            .shared_audit_reason()
            .as_deref(),
            Some("shared-enrollment-kerberos-0x8009030C")
        );
        assert_eq!(
            Error::SharedOffer(SharedEnrollmentExchangeError::WrongScope)
                .shared_audit_reason()
                .as_deref(),
            Some("shared-enrollment-offer")
        );
        assert_eq!(Error::RemoteUnconfirmed.shared_audit_reason(), None);
    }

    #[test]
    fn completed_management_tickets_stay_bound_to_the_original_logon() {
        let mut manager = Manager::new(
            Arc::new(Catalog {
                vaults: BTreeMap::new(),
                users: BTreeMap::new(),
                shared_enrollments: BTreeMap::new(),
                local_enrollment_roots: BTreeMap::new(),
                hosted_share_owners: BTreeMap::new(),
                hosted_share_recipients: BTreeMap::new(),
                protected_share_files: BTreeMap::new(),
                applications: BTreeMap::new(),
                collection_app_scopes: BTreeMap::new(),
                database_connectors: BTreeMap::new(),
            }),
            ProfileId([4; 16]),
            "prompt.exe".into(),
            "work".into(),
        );
        let owner = Owner {
            principal: PrincipalId([5; 16]),
            logon: 6,
            session: 7,
        };
        let ticket = Ticket {
            id: RequestId([8; 16]),
            target: Target::Enrollment(VaultId([9; 16])),
            owner,
        };
        manager.completed.push_back(Completed {
            ticket,
            state: Status::Enrollment(State::Committed([10; 16])),
            expires: Instant::now() + RESULT_WINDOW,
        });
        assert_eq!(
            manager.status(owner, ticket.id),
            Some((
                ticket.target,
                Status::Enrollment(State::Committed([10; 16]))
            ))
        );
        assert_eq!(
            manager.status(Owner { logon: 11, ..owner }, ticket.id),
            None
        );
        let restore_ticket = Ticket {
            id: RequestId([14; 16]),
            target: Target::Restore(RestoreScope {
                vault: VaultId([9; 16]),
                resource: vault_protocol::ResourceId([15; 16]),
                retained: vault_protocol::VersionId([16; 16]),
                current: vault_protocol::VersionId([17; 16]),
            }),
            owner,
        };
        let state = Status::Restore(restore::State::Committed(vault_protocol::VersionId(
            [18; 16],
        )));
        manager.completed.push_back(Completed {
            ticket: restore_ticket,
            state,
            expires: Instant::now() + RESULT_WINDOW,
        });
        assert_eq!(
            manager.status(owner, restore_ticket.id),
            Some((restore_ticket.target, state))
        );
        assert_eq!(
            manager.status(
                Owner {
                    session: 19,
                    ..owner
                },
                restore_ticket.id
            ),
            None
        );
        let scope = DeleteScope {
            vault: VaultId([9; 16]),
            resource: vault_protocol::ResourceId([15; 16]),
            current: vault_protocol::VersionId([17; 16]),
        };
        let deletion = Ticket {
            id: RequestId([20; 16]),
            target: Target::Delete(scope),
            owner,
        };
        let result = Status::Delete(delete::State::Committed(scope.current));
        manager.completed.push_back(Completed {
            ticket: deletion,
            state: result,
            expires: Instant::now() + RESULT_WINDOW,
        });
        assert_eq!(
            manager.status(owner, deletion.id),
            Some((Target::Delete(scope), result))
        );
        assert_eq!(
            manager.status(Owner { logon: 11, ..owner }, deletion.id),
            None
        );
        assert_eq!(
            manager.status(
                Owner {
                    principal: PrincipalId([11; 16]),
                    ..owner
                },
                ticket.id
            ),
            None
        );
        let inventory = Ticket {
            id: RequestId([12; 16]),
            target: Target::Inventory,
            owner,
        };
        let summary = inventory::State::Ready(inventory::Summary {
            entries: 1,
            bytes: 100,
            fingerprint: [13; 32],
        });
        manager.completed_inventory = Some(InventoryCompletion {
            completed: Completed {
                ticket: inventory,
                state: Status::Inventory(summary),
                expires: Instant::now() + RESULT_WINDOW,
            },
            report: Some("review".into()),
        });
        assert_eq!(
            manager.status(owner, inventory.id),
            Some((Target::Inventory, Status::Inventory(summary)))
        );
        assert_eq!(
            manager.status(Owner { logon: 11, ..owner }, inventory.id),
            None
        );
        let recovery = Ticket {
            id: RequestId([11; 16]),
            target: Target::Recovery(VaultId([9; 16]), [10; 16]),
            owner,
        };
        manager.completed.push_back(Completed {
            ticket: recovery,
            state: Status::Recovery(recovery::State::Replaced),
            expires: Instant::now() + RESULT_WINDOW,
        });
        assert_eq!(
            manager.status(owner, recovery.id),
            Some((recovery.target, Status::Recovery(recovery::State::Replaced)))
        );
        assert_eq!(
            manager.status(Owner { logon: 11, ..owner }, recovery.id),
            None
        );
        assert_eq!(
            manager.status(
                Owner {
                    session: 11,
                    ..owner
                },
                ticket.id
            ),
            None
        );
    }
}
