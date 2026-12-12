//! Authorize and publish an installed copy import from one pinned source file.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{manifest::Name, sqlite};
use vault_protocol::{
    Operation, RequestId, ResourceId, SessionId, VaultId, broker::file_copy::State, prompt,
};

use crate::{
    auth::{ledger::file_imports::Binding, prompt_cancel::CancellationRelay},
    coordinator::{
        ApprovalIntent, AuthenticationAttempt, Coordinator, DocumentTarget, FileImportScope,
    },
    documents::{
        DocumentError,
        approval::approval_evidence,
        fresh_id, import,
        migration::{Folder, Inventory, Item, SourceIdentity, StageError},
    },
    ipc::windows::{ImportSourceError, LaunchIdentity},
    isolation::windows::SuspendedProcess,
    sessions::{PresenceProfile, RevokeReason},
};

use super::{Provider, ReceiptOwner, ResolvedApproval, remaining};
use crate::host::{broker::APPROVAL_MS, interactive::InteractiveSession};

pub(in crate::host::broker) struct FileCopyJob {
    pub(in crate::host::broker) ticket: RequestId,
    pub(in crate::host::broker) vault: VaultId,
    pub(in crate::host::broker) anchor: ResourceId,
    pub(in crate::host::broker) folder: Option<SessionId>,
    pub(in crate::host::broker) source: FileCopySource,
    pub(in crate::host::broker) credential: [u8; 16],
    pub(in crate::host::broker) presence: PresenceProfile,
}

pub(in crate::host::broker) enum FileCopySource {
    Copy(zeroize::Zeroizing<String>),
    Empty(Name),
    Folder(zeroize::Zeroizing<String>),
}

struct FileInput {
    name: Name,
    length: u64,
    sha256: [u8; 32],
    contents: Contents,
}

struct FolderInput {
    path: zeroize::Zeroizing<String>,
    name: Name,
    inventory: Inventory,
    resources: BTreeMap<SourceIdentity, ResourceId>,
    root: vault_core::storage::manifest::ManifestId,
}

enum CopyInput {
    File(FileInput),
    Folder(Box<FolderInput>),
}

fn reserve_source_files(
    folder: &Folder,
    resources: &mut BTreeMap<SourceIdentity, ResourceId>,
) -> Result<(), getrandom::Error> {
    for entry in &folder.entries {
        match &entry.item {
            Item::Folder(child) => reserve_source_files(child, resources)?,
            Item::File { identity, .. } => {
                resources.insert(*identity, ResourceId(fresh_id()?));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn trace_folder_copy_source(ticket: RequestId, stage: &str, error: &ImportSourceError) {
    if crate::host::installed::folder_first_fixture_root().is_none() {
        return;
    }
    let detail = match error {
        ImportSourceError::Cancelled => format!("{stage}: cancelled"),
        ImportSourceError::Io(error) => {
            format!(
                "{stage}: I/O kind={:?} win32={:?}",
                error.kind(),
                error.raw_os_error()
            )
        }
        error => format!("{stage}: source blocker={:?}", error.inventory_blocker()),
    };
    crate::host::audit_events::record_office_fixture_stage(ticket.0, &detail);
}

enum Contents {
    File(File),
    Empty,
}

impl Read for Contents {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.read(output),
            Self::Empty => Ok(0),
        }
    }
}

impl Provider {
    pub(in crate::host::broker) fn import_file_copy(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        job: FileCopyJob,
        current_job: impl Fn() -> bool,
    ) -> State {
        let execution = launch.execution();
        let Ok(interactive) = InteractiveSession::observe_operator(launch) else {
            return State::Declined;
        };
        let preflight_deadline = Instant::now() + Duration::from_millis(APPROVAL_MS);
        let job_current = || {
            current_job()
                && job.folder.is_none_or(|folder| {
                    authority
                        .explorer_copy_destination(execution, folder, job.vault, job.credential)
                        .is_ok()
                })
        };
        let current = || {
            job_current()
                && interactive.require_current().is_ok()
                && authority
                    .require_file_import_grant(execution, job.vault, job.anchor)
                    .is_ok()
        };
        if !current() {
            return State::Declined;
        }
        let mut intent = ApprovalIntent {
            execution,
            vault: job.vault,
            resources: vec![job.anchor],
            operations: vec![Operation::Create],
            credential: job.credential,
            presence_profile: job.presence,
            expires_at: 0,
        };
        let Ok(mut resolved) = self.catalog.resolve(
            &intent,
            DocumentTarget {
                session: vault_protocol::SessionId([0; 16]),
                vault: job.vault,
                resource: job.anchor,
            },
        ) else {
            return State::Failed;
        };
        if let Some(folder) = job.folder {
            let Ok(destination) =
                authority.explorer_copy_destination(execution, folder, job.vault, job.credential)
            else {
                return State::Declined;
            };
            if resolved.dedicated_copy_root.is_none()
                || resolved.collection != destination.collection
                || job.anchor != destination.anchor()
            {
                return State::Declined;
            }
            resolved.directories = destination.directories;
        }
        let source = match job.source {
            FileCopySource::Copy(path) => {
                let source = match launch
                    .inspect_import_copy(&path, || Instant::now() < preflight_deadline && current())
                {
                    Ok(source) => source,
                    Err(_) if !current() => return State::Declined,
                    Err(ImportSourceError::ChangedDuringScan(_)) => return State::SourceChanged,
                    Err(_) => return State::SourceUnavailable,
                };
                CopyInput::File(FileInput {
                    name: source.name,
                    length: source.length,
                    sha256: source.sha256,
                    contents: Contents::File(source.file),
                })
            }
            FileCopySource::Empty(name) => CopyInput::File(FileInput {
                name,
                length: 0,
                sha256: Sha256::digest([]).into(),
                contents: Contents::Empty,
            }),
            FileCopySource::Folder(path) => {
                let Some(root) = resolved.dedicated_copy_root else {
                    return State::Declined;
                };
                let Some(name) = std::path::Path::new(path.as_str())
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| vault_protocol::broker::export::valid_windows_file_name(name))
                    .and_then(|name| Name::new(name).ok())
                else {
                    return State::SourceUnavailable;
                };
                let Ok(Ok(scan_session)) =
                    launch.with_operator(|| InteractiveSession::observe(execution.windows_session))
                else {
                    return State::Declined;
                };
                if scan_session.logon_started() != interactive.logon_started() {
                    return State::Declined;
                }
                let scan_current = || {
                    job_current()
                        && Instant::now() < preflight_deadline
                        && scan_session.require_current().is_ok()
                        && authority
                            .require_file_import_grant(execution, job.vault, job.anchor)
                            .is_ok()
                };
                let inventory = match launch.inventory_folder(&path, scan_current) {
                    Ok(inventory) => inventory,
                    Err(_error) => {
                        #[cfg(test)]
                        {
                            let stage = if Instant::now() >= preflight_deadline {
                                "folder copy inventory deadline reached"
                            } else {
                                "folder copy inventory failed"
                            };
                            trace_folder_copy_source(job.ticket, stage, &_error);
                        }
                        return if current() {
                            State::SourceUnavailable
                        } else {
                            State::Declined
                        };
                    }
                };
                let mut resources = BTreeMap::new();
                if reserve_source_files(inventory.root(), &mut resources).is_err() {
                    return State::Failed;
                }
                CopyInput::Folder(Box::new(FolderInput {
                    path,
                    name,
                    inventory,
                    resources,
                    root,
                }))
            }
        };
        let Ok(resource) = fresh_id().map(ResourceId) else {
            return State::Failed;
        };
        let mut scope = FileImportScope {
            collection: resolved.collection,
            anchor: job.anchor,
            resource,
            inventory: [0; 32],
        };
        let session = vault_protocol::SessionId([0; 16]);
        scope.inventory = match &source {
            CopyInput::File(source) => import::Request {
                session,
                scope,
                directories: &resolved.directories,
                dedicated_root: resolved.dedicated_copy_root,
                name: &source.name,
                length: source.length,
                sha256: source.sha256,
            }
            .inventory(),
            CopyInput::Folder(source) => import::FolderCopyRequest {
                session,
                scope,
                directories: &resolved.directories,
                dedicated_root: source.root,
                name: &source.name,
                inventory: &source.inventory,
                resources: &source.resources,
            }
            .inventory_binding(),
        };
        intent.expires_at = authority.now().saturating_add(APPROVAL_MS);
        let deadline = intent.expires_at;
        let attempt = if let Some(folder) = job.folder {
            authority.begin_scoped_file_import(deadline, intent.clone(), scope, folder)
        } else {
            authority.begin_file_import_authentication(deadline, intent.clone(), scope)
        };
        let Ok(attempt) = attempt else {
            return State::Declined;
        };
        let result = self.finish_file_copy(
            authority,
            launch,
            resolved,
            intent,
            attempt,
            scope,
            (job.ticket, interactive, source),
            job_current,
        );
        if !matches!(result, State::Committed(_) | State::FolderCommitted(_)) {
            let _ = authority.revoke(attempt.session, RevokeReason::VerificationFailed);
        }
        result
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the copy boundary keeps source, authority and publication state explicit"
    )]
    fn finish_file_copy(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        mut resolved: ResolvedApproval,
        intent: ApprovalIntent,
        attempt: AuthenticationAttempt,
        scope: FileImportScope,
        (ticket, interactive, source): (RequestId, InteractiveSession, CopyInput),
        current_job: impl Fn() -> bool,
    ) -> State {
        let execution = launch.execution();
        let pending = || {
            current_job()
                && interactive.require_current().is_ok()
                && authority
                    .validate_worker_attachment(attempt.session, execution)
                    .is_ok()
        };
        if authority.pending_file_import_review(attempt, intent.expires_at, &intent) != Ok(scope)
            || !pending()
        {
            return State::Declined;
        }
        let Ok(verify_for_ms) = remaining(intent.expires_at, authority.now()) else {
            return State::Declined;
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let Ok(enrollment) = resolved.ledger.current(intent.credential) else {
            return State::Failed;
        };
        let Ok(assertion_request) = enrollment.request(attempt.challenge) else {
            return State::Failed;
        };
        let native_proof = || {
            let prompt_launch = launch
                .for_profile(self.prompt_profile)
                .map_err(|_| State::Failed)?;
            let child = SuspendedProcess::start_approval(
                prompt_launch,
                &self.executable,
                &self.workspace_parent,
            )
            .map_err(|_| State::Failed)?;
            let cancellation = authority
                .watch_approval(attempt, execution)
                .map_err(|_| State::Declined)?;
            let relay = CancellationRelay::new(cancellation).map_err(|_| State::Failed)?;
            let (process, endpoint) = relay.launch_prompt(child).map_err(|_| State::Failed)?;
            let binding = prompt::Binding {
                id: ticket,
                session: attempt.session,
                challenge: attempt.challenge,
            };
            let proof = match &source {
                CopyInput::File(source) => endpoint.exchange_file_copy(
                    &prompt::import::Offer {
                        binding,
                        scope: prompt::import::Scope {
                            vault: scope.collection.vault,
                            collection: scope.collection.collection,
                            key_id: scope.collection.key_id,
                            resource: scope.resource,
                            length: source.length,
                            verify_for_ms,
                            user_label: &resolved.user_label,
                            vault_label: resolved.resource_name.as_str(),
                            document_label: source.name.as_str(),
                        },
                        rp_id: assertion_request.rp_id(),
                        credential: assertion_request.credential_id(),
                        prf_input: assertion_request.prf_input(),
                    },
                    &enrollment,
                    deadline,
                    pending,
                    matches!(&source.contents, Contents::Empty),
                ),
                CopyInput::Folder(source) => endpoint.exchange_folder_copy(
                    &prompt::migration::Offer {
                        binding,
                        scope: prompt::migration::Scope {
                            vault: scope.collection.vault,
                            collection: scope.collection.collection,
                            key_id: scope.collection.key_id,
                            inventory: scope.inventory,
                            entries: source.inventory.entry_count() as u32,
                            bytes: source.inventory.total_bytes(),
                            verify_for_ms,
                            user_label: &resolved.user_label,
                            vault_label: resolved.resource_name.as_str(),
                            folder_label: source.name.as_str(),
                        },
                        rp_id: assertion_request.rp_id(),
                        credential: assertion_request.credential_id(),
                        prf_input: assertion_request.prf_input(),
                    },
                    &enrollment,
                    deadline,
                    pending,
                ),
            }
            .map_err(|_| State::Failed)?
            .ok_or(State::Declined)?;
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| State::Declined)?;
            Ok(proof)
        };
        #[cfg(test)]
        let proof = if let Some(authenticator) = &self.software_authenticator {
            authenticator
                .lock()
                .map_err(|_| State::Failed)
                .and_then(|mut authenticator| {
                    authenticator
                        .verify_fixture_approval(
                            authority,
                            &enrollment,
                            attempt.challenge,
                            &assertion_request,
                        )
                        .ok_or(State::Declined)
                })
        } else {
            native_proof()
        };
        #[cfg(not(test))]
        let proof = native_proof();
        let proof = match proof {
            Ok(proof) => proof,
            Err(state) => return state,
        };
        if !pending() {
            return State::Declined;
        }
        let Ok(presence) = (self.observe_presence)(
            authority,
            attempt.session,
            proof.recipient(),
            intent.presence_profile,
        ) else {
            return State::Declined;
        };
        let Ok(evidence) = approval_evidence(
            execution,
            attempt.session,
            scope.collection.vault,
            scope.collection,
            &proof,
            presence,
        ) else {
            return State::Declined;
        };
        if authority
            .validate_file_import_approval(attempt.session, &evidence, scope)
            .is_err()
            || !pending()
        {
            return State::Declined;
        }
        let key = (|| {
            let assertion = resolved.ledger.accept(attempt.challenge, proof).ok()?;
            let recipient = assertion.into_recipient_key().ok()?;
            recipient
                .unwrap_collection(scope.collection, &resolved.envelope)
                .ok()
        })();
        let Some(key) = key else {
            return State::Failed;
        };
        if !pending() || authority.activate(attempt.session, evidence).is_err() {
            return State::Declined;
        }
        let Some(collection_path) = resolved
            .store
            .database_path()
            .map(std::path::Path::to_path_buf)
        else {
            return State::Failed;
        };
        let binding = Binding {
            ticket,
            owner: ReceiptOwner {
                principal: execution.principal,
                logon: execution.logon,
                windows_session: execution.windows_session,
                logon_started: interactive.logon_started(),
            },
            credential: intent.credential,
            scope,
        };
        let configured_root = self.catalog.first_import(
            execution.principal,
            scope.collection.vault,
            scope.collection.collection,
        );
        let source = match source {
            CopyInput::File(source) => source,
            CopyInput::Folder(source) => {
                let Some(configured) = configured_root else {
                    return State::Declined;
                };
                let Ok(files) = launch.migration_source(&source.path) else {
                    return State::SourceUnavailable;
                };
                if interactive.require_current().is_err() {
                    return State::Declined;
                }
                let request = import::FolderCopyRequest {
                    session: attempt.session,
                    scope,
                    directories: &resolved.directories,
                    dedicated_root: source.root,
                    name: &source.name,
                    inventory: &source.inventory,
                    resources: &source.resources,
                };
                let result = import::import_folder_copy(
                    authority,
                    &mut resolved.store,
                    &key,
                    execution,
                    request,
                    &files,
                    current_job,
                    |fingerprint, staged| {
                        interactive
                            .require_current()
                            .map_err(|_| io::ErrorKind::Interrupted)?;
                        resolved
                            .ledger
                            .prepare_folder_copy(
                                binding,
                                configured,
                                &resolved.directories,
                                fingerprint,
                                staged,
                            )
                            .map_err(|error| match error {
                                crate::auth::ledger::Error::Sqlite(error) => {
                                    io::Error::other(error)
                                }
                                crate::auth::ledger::Error::Io(error) => error,
                                _ => io::Error::other(
                                    "folder copy reservation could not be recorded",
                                ),
                            })?;
                        interactive
                            .require_current()
                            .map_err(|_| io::ErrorKind::Interrupted.into())
                    },
                );
                return match result {
                    Ok(_)
                    | Err(import::FolderCopyError::Document(DocumentError::Storage(
                        sqlite::Error::DurabilityUnknown(_),
                    ))) => {
                        match resolved.ledger.reconcile_folder_copy(
                            binding,
                            configured,
                            &collection_path,
                        ) {
                            Ok(Some(count)) => {
                                self.catalog.publish_folder_copy_access(
                                    authority,
                                    &resolved.ledger,
                                    binding,
                                    Some(execution),
                                );
                                State::FolderCommitted(count)
                            }
                            _ => State::Unconfirmed,
                        }
                    }
                    Err(import::FolderCopyError::Staging(StageError::Cancelled)) => State::Declined,
                    Err(import::FolderCopyError::Staging(
                        StageError::InventoryMismatch | StageError::ContentMismatch,
                    )) => State::SourceChanged,
                    Err(import::FolderCopyError::Staging(StageError::Source(_error))) => {
                        #[cfg(test)]
                        trace_folder_copy_source(ticket, "folder copy staging failed", &_error);
                        State::SourceUnavailable
                    }
                    Err(import::FolderCopyError::Staging(StageError::Storage(error))) => {
                        Self::copy_failure(DocumentError::Storage(error))
                    }
                    Err(import::FolderCopyError::Document(error)) => Self::copy_failure(error),
                    Err(_) => State::Failed,
                };
            }
        };
        let request = import::Request {
            session: attempt.session,
            scope,
            directories: &resolved.directories,
            dedicated_root: resolved.dedicated_copy_root,
            name: &source.name,
            length: source.length,
            sha256: source.sha256,
        };
        let result = import::import_copy(
            authority,
            &mut resolved.store,
            &key,
            execution,
            request,
            source.contents,
            || {
                if current_job() && interactive.require_current().is_ok() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::Interrupted.into())
                }
            },
            |fingerprint, version| {
                let name =
                    Name::new(source.name.as_str()).map_err(|_| io::ErrorKind::InvalidData)?;
                resolved
                    .ledger
                    .prepare_file_import(
                        binding,
                        &resolved.directories,
                        name,
                        fingerprint,
                        version,
                        configured_root,
                    )
                    .map_err(|error| match error {
                        crate::auth::ledger::Error::Sqlite(error) => io::Error::other(error),
                        crate::auth::ledger::Error::Io(error) => error,
                        _ => io::Error::other("file import reservation could not be recorded"),
                    })
            },
        );
        // The path remains pinned by resolved even when the collection
        // transaction returned an uncertain durability result.
        match result {
            Ok(_) | Err(DocumentError::Storage(sqlite::Error::DurabilityUnknown(_))) => {
                match resolved.ledger.reconcile_file_import(
                    binding,
                    &collection_path,
                    configured_root,
                ) {
                    Ok(Some(_)) => {
                        self.catalog
                            .publish_file_copy_access(authority, &resolved.ledger, binding);
                        authority.record_live_file_copy(execution, binding.credential, scope);
                        State::Committed(scope.resource)
                    }
                    _ => State::Unconfirmed,
                }
            }
            Err(error) => Self::copy_failure(error),
        }
    }

    fn copy_failure(error: DocumentError) -> State {
        match error {
            DocumentError::NameOccupied => State::NameOccupied,
            DocumentError::FolderFull => State::FolderFull,
            DocumentError::Storage(sqlite::Error::QuotaExceeded(_)) => State::QuotaExceeded,
            error if error.storage_full() => State::StorageFull,
            DocumentError::ContentMismatch
            | DocumentError::Storage(sqlite::Error::Object(
                vault_core::storage::object::Error::InvalidLength,
            )) => State::SourceChanged,
            DocumentError::StaleVersion | DocumentError::Storage(sqlite::Error::Conflict) => {
                State::DestinationChanged
            }
            DocumentError::Authority(_) => State::Declined,
            _ => State::Failed,
        }
    }
}
