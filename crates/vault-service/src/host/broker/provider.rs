//! Join service-owned approval inputs, the private prompt and key release.

mod file_import;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_policy;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) mod protected_programs;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) mod protected_restore;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) mod protected_release;
pub(super) mod retention;
mod shared_view;
pub(super) use file_import::{FileCopyJob, FileCopySource};

use std::{
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey, ENVELOPE_BYTES, RecipientIdentity},
    manifest::Name,
    sqlite::Store,
};
use vault_protocol::windows::companion::DesktopLabels;
use vault_protocol::{ProfileId, RequestId, SessionId, VersionId, broker::export::State, prompt};

use crate::{
    auth::{
        ledger::{
            DeleteOutcome, ExportOutcome, Ledger, RestoreOutcome,
            change_receipts::{Binding as ChangeReceipt, Kind as ReceiptKind},
            export_receipts::{ReceiptBinding, ReceiptOwner},
        },
        presence::Monitor,
        prompt_cancel::CancellationRelay,
    },
    coordinator::{
        CollectionReviewAttempt, Coordinator, DeleteScope, DeletedRestoreScope, DocumentRenewal,
        DocumentTarget, ExportScope, FolderRenewal, RenewalEvidence, RestoreScope,
    },
    documents::{
        DocumentError, OpenError,
        approval::{
            Binding, DeleteDocument, DeletedRestoreDocument, ExportDocument, Prepared,
            PreparedFolder, PresenceObservation, RestoreDocument,
        },
    },
    domain::ManagedDocumentGrant,
    ipc::windows::{BoundExportDestination, ImportSourceError, LaunchIdentity},
    isolation::windows::{CredentialDesktop, SuspendedProcess},
    sessions::{PresenceProfile, RevokeReason},
    windows_security::PinnedServiceDirectory,
};

use super::{
    ApprovalDeclined, ApprovalRequest, Approver, FolderAppProfile, InteractiveSession,
    MigratedDirectory, catalog::Catalog,
};

/// Information selected by the protected vault and deployment catalog.
/// The filename must match the authenticated manifest before activation.
pub struct ResolvedApproval {
    pub user_label: String,
    pub application_label: String,
    pub resource_name: Name,
    pub directories: Vec<[u8; 16]>,
    pub collection: CollectionIdentity,
    pub envelope: [u8; ENVELOPE_BYTES],
    pub(super) dedicated_copy_root: Option<vault_core::storage::manifest::ManifestId>,
    pub ledger: Ledger,
    pub store: Store,
    pub(super) storage_pins: [PinnedServiceDirectory; 2],
}

impl ResolvedApproval {
    fn matches_owned_document(&self, target: DocumentTarget, credential: [u8; 16]) -> bool {
        self.ledger
            .owned_document_resource(target.resource, credential)
            .is_ok_and(|owned| {
                owned.collection == self.collection
                    && owned.directories == self.directories
                    && owned.name == self.resource_name
                    && owned.envelope == self.envelope
            })
    }
}

pub type ObservePresence = dyn Fn(
        &Coordinator,
        SessionId,
        RecipientIdentity,
        PresenceProfile,
    ) -> Result<PresenceObservation, ApprovalDeclined>
    + Send
    + Sync;

/// Share the service's device monitor with the approval provider.
pub fn connection_observer(monitor: Arc<Mutex<Monitor>>) -> Arc<ObservePresence> {
    Arc::new(move |authority, session, recipient, profile| {
        monitor
            .lock()
            .map_err(|_| ApprovalDeclined)?
            .observe(authority, session, recipient, profile)
            .map_err(|_| ApprovalDeclined)
    })
}

/// Configure with a protected catalog and a device monitor. WebAuthn output
/// by itself supplies neither display metadata nor continued presence.
#[derive(Clone)]
pub struct Provider {
    pub executable: PathBuf,
    pub workspace_parent: PathBuf,
    pub(crate) export_stage_directories: BTreeMap<u32, PathBuf>,
    pub prompt_profile: ProfileId,
    pub catalog: Arc<Catalog>,
    pub observe_presence: Arc<ObservePresence>,
    // ADR 0776: synthetic proofs exist only in a unit-test binary.
    #[cfg(test)]
    pub(crate) software_authenticator:
        Option<Arc<Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>>>,
}

#[derive(Clone, Copy)]
enum Purpose<'a> {
    Document,
    Export(&'a BoundExportDestination, ExportScope),
    Change(DocumentChange),
}

#[derive(Clone, Copy)]
pub(super) enum DocumentChange {
    Restore(RestoreMode),
    Delete(DeleteScope),
}

pub(super) enum FolderApprovalError {
    Failed,
    Canceled,
    Expired,
}

impl From<ApprovalDeclined> for FolderApprovalError {
    fn from(_: ApprovalDeclined) -> Self {
        Self::Failed
    }
}

#[derive(Clone, Copy)]
pub(super) enum RestoreMode {
    Existing(RestoreScope),
    Deleted(DeletedRestoreScope),
}

impl DocumentChange {
    pub(super) fn receipt(self, ticket: RequestId, owner: ReceiptOwner) -> ChangeReceipt {
        let (vault, resource, base, retained, kind) = match self {
            Self::Restore(RestoreMode::Existing(scope)) => (
                scope.vault,
                scope.resource,
                scope.current,
                Some(scope.retained),
                ReceiptKind::Restore,
            ),
            Self::Restore(RestoreMode::Deleted(scope)) => (
                scope.vault,
                scope.resource,
                scope.removed,
                Some(scope.retained),
                ReceiptKind::RestoreDeleted,
            ),
            Self::Delete(scope) => (
                scope.vault,
                scope.resource,
                scope.current,
                None,
                ReceiptKind::Delete,
            ),
        };
        ChangeReceipt {
            ticket,
            vault,
            owner,
            resource,
            base,
            retained,
            kind,
        }
    }
}

impl DocumentChange {
    fn prompt_action(self) -> prompt::document_change::Action {
        match self {
            Self::Restore(RestoreMode::Existing(scope)) => {
                prompt::document_change::Action::Restore {
                    retained: scope.retained,
                    current: scope.current,
                }
            }
            Self::Restore(RestoreMode::Deleted(scope)) => {
                prompt::document_change::Action::RestoreDeleted {
                    retained: scope.retained,
                    removed: scope.removed,
                }
            }
            Self::Delete(scope) => prompt::document_change::Action::Delete {
                current: scope.current,
            },
        }
    }
}

impl Provider {
    fn start_initial_prompt(
        &self,
        launch: LaunchIdentity,
        labels: Option<DesktopLabels<'_>>,
        deadline: Instant,
        current: &dyn Fn() -> bool,
    ) -> Result<SuspendedProcess, ApprovalDeclined> {
        if Instant::now() >= deadline || !current() {
            return Err(ApprovalDeclined);
        }
        let child = match labels {
            Some(labels) => SuspendedProcess::start_approval_on_new_desktop(
                launch,
                &self.executable,
                &self.workspace_parent,
                labels,
                deadline,
            ),
            None => {
                SuspendedProcess::start_approval(launch, &self.executable, &self.workspace_parent)
            }
        }
        .map_err(|_| ApprovalDeclined)?;
        if Instant::now() >= deadline || !current() {
            return Err(ApprovalDeclined);
        }
        if labels.is_some() {
            child
                .show_approval_desktop()
                .map_err(|_| ApprovalDeclined)?;
        }
        if Instant::now() >= deadline || !current() {
            return Err(ApprovalDeclined);
        }
        Ok(child)
    }

    fn start_session_prompt(
        &self,
        launch: LaunchIdentity,
        desktop: Option<&CredentialDesktop>,
        deadline: Instant,
        current: &dyn Fn() -> bool,
    ) -> Result<SuspendedProcess, ApprovalDeclined> {
        if !current() {
            return Err(ApprovalDeclined);
        }
        let child = match desktop {
            Some(desktop) => SuspendedProcess::start_approval_on_desktop(
                launch,
                &self.executable,
                &self.workspace_parent,
                desktop,
                deadline,
            ),
            None => {
                SuspendedProcess::start_approval(launch, &self.executable, &self.workspace_parent)
            }
        }
        .map_err(|_| ApprovalDeclined)?;
        if !current() {
            return Err(ApprovalDeclined);
        }
        if let Some(desktop) = desktop {
            desktop.show(deadline).map_err(|_| ApprovalDeclined)?;
        }
        if !current() {
            return Err(ApprovalDeclined);
        }
        Ok(child)
    }

    pub(super) fn review_collection_save(
        &self,
        authority: &Coordinator,
        launch: LaunchIdentity,
        interactive: &InteractiveSession,
        attempt: &CollectionReviewAttempt,
        desktop: Option<&CredentialDesktop>,
    ) -> Result<(), ApprovalDeclined> {
        let current = || {
            interactive.require_current().is_ok()
                && authority.verify_collection_review(attempt).is_ok()
        };
        let execution = attempt.intent.execution;
        let prompt_execution = launch.execution();
        if prompt_execution.profile != self.prompt_profile
            || prompt_execution.principal != execution.principal
            || prompt_execution.logon != execution.logon
            || prompt_execution.windows_session != execution.windows_session
            || !current()
        {
            return Err(ApprovalDeclined);
        }
        let target = attempt.target;
        let mut resolved = self.catalog.resolve(&attempt.intent, target)?;
        if resolved.collection != attempt.candidate.collection {
            return Err(ApprovalDeclined);
        }
        let enrollment = resolved
            .ledger
            .current(attempt.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let assertion = enrollment
            .request(attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.principal != execution.principal
            || recipient.vault != target.vault
            || recipient.record_id != attempt.intent.credential
        {
            return Err(ApprovalDeclined);
        }
        let native_proof = || {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
            let cancellation = authority
                .watch_collection_review(attempt)
                .map_err(|_| ApprovalDeclined)?;
            let end = Instant::now()
                + Duration::from_millis(u64::from(remaining(attempt.deadline, authority.now())?));
            let prompt = self.start_session_prompt(launch, desktop, end, &current)?;
            let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
            let (process, endpoint) = relay.launch_prompt(prompt).map_err(|_| ApprovalDeclined)?;
            let verify_for_ms = remaining(attempt.deadline, authority.now())?;
            let proof = endpoint
                .exchange_document_change(
                    &prompt::document_change::Offer {
                        binding: prompt::Binding {
                            id: RequestId(id),
                            session: target.session,
                            challenge: attempt.challenge,
                        },
                        scope: prompt::document_change::Scope {
                            vault: target.vault,
                            resource: target.resource,
                            profile: execution.profile,
                            action: prompt::document_change::Action::ApproveCollectionSave {
                                collection: attempt.candidate.collection.collection,
                                base_sequence: attempt.candidate.base.sequence,
                                summary: attempt.candidate.summary,
                            },
                            user_label: &resolved.user_label,
                            application_label: &resolved.application_label,
                            document_label: resolved.resource_name.as_str(),
                            verify_for_ms,
                        },
                        rp_id: assertion.rp_id(),
                        credential: assertion.credential_id(),
                        prf_input: assertion.prf_input(),
                    },
                    &enrollment,
                    end,
                    current,
                )
                .map_err(|_| ApprovalDeclined)?
                .ok_or(ApprovalDeclined)?;
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            Ok(proof)
        };
        #[cfg(test)]
        let fixture_authenticator = self.software_authenticator.as_ref().filter(|_| {
            crate::host::installed::folder_first_fixture_root()
                .is_some_and(|root| root.join("enable-collection-save-review-fixture").is_file())
        });
        #[cfg(test)]
        let proof = if let Some(authenticator) = fixture_authenticator {
            // Use the same fresh challenge and durable approval as a native review.
            authenticator
                .lock()
                .map_err(|_| ApprovalDeclined)?
                .verify_fixture_approval(authority, &enrollment, attempt.challenge, &assertion)
                .ok_or(ApprovalDeclined)?
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;
        if !current() {
            return Err(ApprovalDeclined);
        }
        let durable = resolved
            .ledger
            .accept(attempt.challenge, proof)
            .map_err(|_| ApprovalDeclined)?;
        let presence = (self.observe_presence)(
            authority,
            target.session,
            recipient,
            attempt.intent.presence_profile,
        )?;
        authority
            .approve_collection_save(attempt, &durable, &presence)
            .map_err(|_| ApprovalDeclined)
    }

    pub(super) fn renew_document(
        &self,
        authority: &Coordinator,
        (prompt_launch, desktop): (LaunchIdentity, Option<&CredentialDesktop>),
        interactive: InteractiveSession,
        renewal: DocumentRenewal,
        directory: Option<(LaunchIdentity, Vec<ManagedDocumentGrant>)>,
        hardware_ms: u64,
    ) -> Result<(), ApprovalDeclined> {
        let DocumentRenewal {
            session,
            attempt,
            intent,
            deadline,
            managed,
            retained_hardware,
        } = renewal;
        if managed != directory.is_some() || (retained_hardware && !managed) {
            return Err(ApprovalDeclined);
        }
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .validate_renewal(session, attempt, intent.execution)
                    .is_ok()
        };
        let [resource] = intent.resources.as_slice() else {
            return Err(ApprovalDeclined);
        };
        let prompt_execution = prompt_launch.execution();
        if !current()
            || prompt_execution.profile != self.prompt_profile
            || prompt_execution.principal != intent.execution.principal
            || prompt_execution.logon != intent.execution.logon
            || prompt_execution.windows_session != intent.execution.windows_session
        {
            return Err(ApprovalDeclined);
        }
        let target = DocumentTarget {
            session,
            vault: intent.vault,
            resource: *resource,
        };
        let mut resolved = self.catalog.resolve(&intent, target)?;
        let enrollment = resolved
            .ledger
            .current(intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != intent.vault
            || recipient.principal != intent.execution.principal
            || recipient.record_id != intent.credential
        {
            return Err(ApprovalDeclined);
        }
        let now = authority.now();
        let verify_for_ms = remaining(deadline, now)?;
        let end = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let (challenge, credential) = if retained_hardware {
            // ADR 0766 stage 4: the group recheck below and the live key
            // presence check renew this managed document without another
            // touch. The coordinator limits this to the window of the last
            // assertion and checks it again on completion.
            (attempt.challenge, recipient.record_id)
        } else {
            let assertion = enrollment
                .request(attempt.challenge)
                .map_err(|_| ApprovalDeclined)?;
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
            let cancellation = authority
                .watch_renewal(session, attempt, intent.execution)
                .map_err(|_| ApprovalDeclined)?;
            let child = self.start_session_prompt(prompt_launch, desktop, end, &current)?;
            let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
            let (process, endpoint) = relay.launch_prompt(child).map_err(|_| ApprovalDeclined)?;
            let proof = endpoint
                .exchange_renewal(
                    &prompt::Offer {
                        binding: prompt::Binding {
                            id: RequestId(id),
                            session,
                            challenge: attempt.challenge,
                        },
                        scope: prompt::Scope {
                            vault: intent.vault,
                            resource: *resource,
                            profile: intent.execution.profile,
                            mode: intent.editor_mode().ok_or(ApprovalDeclined)?,
                            user_label: &resolved.user_label,
                            application_label: &resolved.application_label,
                            resource_label: resolved.resource_name.as_str(),
                            workspace_name: None,
                            verify_for_ms: remaining(deadline, authority.now())?,
                            access_for_ms: remaining(intent.expires_at, now)?,
                        },
                        rp_id: assertion.rp_id(),
                        credential: assertion.credential_id(),
                        prf_input: assertion.prf_input(),
                    },
                    &enrollment,
                    end,
                    current,
                )
                .map_err(|_| ApprovalDeclined)?
                .ok_or(ApprovalDeclined)?;
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            drop(process);
            if !current() || proof.recipient() != recipient {
                return Err(ApprovalDeclined);
            }
            let durable = resolved
                .ledger
                .accept(attempt.challenge, proof)
                .map_err(|_| ApprovalDeclined)?;
            (durable.challenge(), durable.recipient().record_id)
        };
        let fresh_grants = if let Some((directory_launch, rules)) = directory {
            let end = end.min(Instant::now() + Duration::from_millis(super::DIRECTORY_LOOKUP_MS));
            let query = directory_launch
                .lookup_renewal_grants(rules)
                .map_err(|_| ApprovalDeclined)?;
            while !query.is_finished() {
                if Instant::now() >= end || !current() {
                    return Err(ApprovalDeclined);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if Instant::now() >= end || !current() {
                return Err(ApprovalDeclined);
            }
            Some(
                query
                    .join()
                    .map_err(|_| ApprovalDeclined)?
                    .map_err(|_| ApprovalDeclined)?,
            )
        } else {
            None
        };
        let presence =
            (self.observe_presence)(authority, session, recipient, intent.presence_profile)?;
        if !current()
            || presence.session != session
            || presence.recipient != recipient
            || presence.profile != intent.presence_profile
        {
            return Err(ApprovalDeclined);
        }
        let evidence = RenewalEvidence {
            challenge,
            credential,
            execution: intent.execution,
            expires_at: intent.expires_at,
            presence_valid_until: presence.valid_until,
        };
        match fresh_grants {
            Some(grants) => authority.complete_managed_document_renewal(
                session,
                attempt,
                evidence,
                target,
                &grants,
                retained_hardware.then_some(hardware_ms),
            ),
            None => authority.complete_renewal(session, attempt, evidence),
        }
        .map_err(|_| ApprovalDeclined)
    }

    /// ADR 0766 stage 3: ask once to keep a folder session unlocked. Its child
    /// app sessions move to the new expiry when the renewal completes, so they
    /// do not ask on their own. The prompt reuses the folder-unlock layout, so
    /// it lists the same files and apps the folder was unlocked for.
    pub(super) fn renew_folder(
        &self,
        authority: &Coordinator,
        (prompt_launch, desktop): (LaunchIdentity, Option<&CredentialDesktop>),
        interactive: InteractiveSession,
        renewal: FolderRenewal,
    ) -> Result<(), ApprovalDeclined> {
        let FolderRenewal {
            session,
            attempt,
            intent,
            deadline,
            apps,
        } = renewal;
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .validate_renewal(session, attempt, intent.execution)
                    .is_ok()
        };
        let prompt_execution = prompt_launch.execution();
        if apps.is_empty()
            || !current()
            || prompt_execution.profile != self.prompt_profile
            || prompt_execution.principal != intent.execution.principal
            || prompt_execution.logon != intent.execution.logon
            || prompt_execution.windows_session != intent.execution.windows_session
        {
            return Err(ApprovalDeclined);
        }
        let mut resolved = self.catalog.resolve_folder_renewal(&intent)?;
        let enrollment = resolved
            .ledger
            .current(intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != intent.vault
            || recipient.principal != intent.execution.principal
            || recipient.record_id != intent.credential
        {
            return Err(ApprovalDeclined);
        }
        let mut labels = Vec::with_capacity(apps.len());
        for (profile, mode) in apps.iter() {
            let label = self
                .catalog
                .applications
                .get(profile)
                .ok_or(ApprovalDeclined)?;
            prompt::validate_label(label).map_err(|_| ApprovalDeclined)?;
            let access = match mode {
                super::Mode::View => "view only",
                super::Mode::Edit => "view and edit",
            };
            labels.push(format!("{label} ({access})"));
        }
        let labels = labels.join("\n");
        prompt::folder::validate_application_label(&labels, true).map_err(|_| ApprovalDeclined)?;
        let assertion = enrollment
            .request(attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
        let cancellation = authority
            .watch_renewal(session, attempt, intent.execution)
            .map_err(|_| ApprovalDeclined)?;
        let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
        let now = authority.now();
        let verify_for_ms = remaining(deadline, now)?;
        let access_for_ms = remaining(intent.expires_at, now)?;
        let end = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let child = self.start_session_prompt(prompt_launch, desktop, end, &current)?;
        let (process, endpoint) = relay.launch_prompt(child).map_err(|_| ApprovalDeclined)?;
        let offer = prompt::folder::Offer {
            binding: prompt::Binding {
                id: RequestId(id),
                session,
                challenge: attempt.challenge,
            },
            vault: intent.vault,
            profile: intent.execution.profile,
            user_label: &resolved.user_label,
            application_label: &labels,
            navigation_only: false,
            app_access: true,
            files: resolved
                .files
                .iter()
                .map(|(resource, name)| prompt::folder::File {
                    resource: *resource,
                    name: name.as_str(),
                })
                .collect(),
            verify_for_ms: remaining(deadline, authority.now())?,
            access_for_ms,
            rp_id: assertion.rp_id(),
            credential: assertion.credential_id(),
            prf_input: assertion.prf_input(),
        };
        let proof = endpoint
            .exchange_folder(&offer, &enrollment, end, current)
            .map_err(|_| ApprovalDeclined)?
            .ok_or(ApprovalDeclined)?;
        process
            .wait_for_exit(
                Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
            )
            .map_err(|_| ApprovalDeclined)?;
        drop(process);
        if !current() || proof.recipient() != recipient {
            return Err(ApprovalDeclined);
        }
        let durable = resolved
            .ledger
            .accept(attempt.challenge, proof)
            .map_err(|_| ApprovalDeclined)?;
        let presence =
            (self.observe_presence)(authority, session, recipient, intent.presence_profile)?;
        if !current()
            || presence.session != session
            || presence.recipient != recipient
            || presence.profile != intent.presence_profile
        {
            return Err(ApprovalDeclined);
        }
        authority
            .complete_folder_renewal(
                session,
                attempt,
                RenewalEvidence {
                    challenge: durable.challenge(),
                    credential: durable.recipient().record_id,
                    execution: intent.execution,
                    expires_at: intent.expires_at,
                    presence_valid_until: presence.valid_until,
                },
            )
            .map_err(|_| ApprovalDeclined)
    }

    pub(super) fn approve_host_snapshot(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
    ) -> Result<Prepared, ApprovalDeclined> {
        if launch.execution().profile != crate::installed_policy::HOST_SNAPSHOT_PROFILE {
            return Err(ApprovalDeclined);
        }
        self.approve(authority, launch, request, Purpose::Document)
            .map(|(prepared, _, _)| prepared)
    }

    pub fn into_approver(self: Arc<Self>) -> Arc<Approver> {
        Arc::new(move |authority, launch, request| {
            self.approve(authority, launch, request, Purpose::Document)
                .map(|(prepared, _, _)| prepared)
        })
    }

    pub(super) fn approve_folder(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        migration: Option<MigratedDirectory>,
        apps: Vec<FolderAppProfile>,
        explorer: bool,
    ) -> Result<PreparedFolder, FolderApprovalError> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let identity = request.intent.execution;
        if launch.execution() != identity || self.prompt_profile == identity.profile {
            return Err(FolderApprovalError::Failed);
        }
        let resolved = self
            .catalog
            .resolve_folder(authority, &request, migration, explorer, None)?;
        let enrollment = resolved
            .ledger
            .current(request.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let assertion = enrollment
            .request(request.attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
        let ApprovalRequest {
            attempt,
            deadline,
            intent,
            cancellation,
            interactive,
            ..
        } = request;
        let now = authority.now();
        let verify_for_ms = remaining(deadline.min(intent.expires_at), now)?;
        let access_for_ms = if intent.expires_at == u64::MAX {
            prompt::folder::ACCESS_UNTIL_LOCK
        } else {
            remaining(intent.expires_at, now)?
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let session = attempt.session;
        let empty_root = resolved.empty_root_anchor();
        let navigation_label = resolved
            .navigation_label()
            .or(empty_root.map(|_| "Mexasafe folder"));
        let mut approved_apps = BTreeMap::new();
        let mut labels = Vec::new();
        let mut protected_initial_prompt = false;
        if intent.presence_profile == PresenceProfile::ConnectionMonitored {
            for app in apps
                .into_iter()
                .filter(|app| app.collections.contains(&resolved.collection()))
            {
                prompt::validate_label(&app.label).map_err(|_| ApprovalDeclined)?;
                let access = match app.mode {
                    super::Mode::View => "view only",
                    super::Mode::Edit => "view and edit",
                };
                labels.push(format!("{} ({access})", app.label));
                protected_initial_prompt |= app.companion_workspace;
                approved_apps.insert(app.id, app.mode);
            }
        }
        let labels = labels.join("\n");
        let labels = if explorer && !labels.is_empty() {
            format!("File Explorer (file names)\n{labels}")
        } else {
            labels
        };
        let app_access = !approved_apps.is_empty();
        if app_access {
            prompt::folder::validate_application_label(&labels, true)
                .map_err(|_| ApprovalDeclined)?;
        }
        let offer = prompt::folder::Offer {
            binding: prompt::Binding {
                id: RequestId(id),
                session,
                challenge: attempt.challenge,
            },
            vault: intent.vault,
            profile: identity.profile,
            user_label: &resolved.user_label,
            application_label: if app_access {
                &labels
            } else if explorer {
                "File Explorer (file names)"
            } else {
                &resolved.application_label
            },
            navigation_only: navigation_label.is_some(),
            app_access,
            files: if let Some(anchor) = empty_root {
                vec![prompt::folder::File {
                    resource: anchor,
                    name: "Mexasafe folder",
                }]
            } else {
                resolved
                    .files()
                    .iter()
                    .map(|(resource, name)| prompt::folder::File {
                        resource: *resource,
                        name: navigation_label.unwrap_or(name.as_str()),
                    })
                    .collect()
            },
            verify_for_ms,
            access_for_ms,
            rp_id: assertion.rp_id(),
            credential: assertion.credential_id(),
            prf_input: assertion.prf_input(),
        };
        let pending = || {
            authority
                .validate_worker_attachment(session, identity)
                .is_ok()
        };
        let native_proof = || -> Result<_, FolderApprovalError> {
            let launch = launch
                .for_profile(self.prompt_profile)
                .map_err(|_| ApprovalDeclined)?;
            let child = self.start_initial_prompt(
                launch,
                (app_access && protected_initial_prompt).then_some(DesktopLabels {
                    application: "Folder access",
                    folder: navigation_label.unwrap_or("Mexasafe folder"),
                }),
                deadline,
                &|| pending() && interactive.require_current().is_ok(),
            )?;
            let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
            let (process, endpoint) = relay.launch_prompt(child).map_err(|_| ApprovalDeclined)?;
            let proof = endpoint.exchange_folder(&offer, &enrollment, deadline, pending);
            if Instant::now() >= deadline {
                return Err(FolderApprovalError::Expired);
            }
            let proof = proof
                .map_err(|_| ApprovalDeclined)?
                .ok_or(FolderApprovalError::Canceled)?;
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            Ok(proof)
        };
        #[cfg(test)]
        let proof = if let Some(authenticator) = &self.software_authenticator {
            let proof = authenticator
                .lock()
                .map_err(|_| ApprovalDeclined)?
                .verify_fixture_approval(authority, &enrollment, attempt.challenge, &assertion)
                .ok_or(ApprovalDeclined)?;
            crate::host::audit_events::record_office_fixture_approval(session.0);
            proof
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;
        if !pending() || interactive.require_current().is_err() {
            return Err(FolderApprovalError::Failed);
        }
        let presence = (self.observe_presence)(
            authority,
            session,
            proof.recipient(),
            intent.presence_profile,
        )?;
        let prepared = resolved.prepare(authority, session, &intent, proof, presence);
        #[cfg(test)]
        if self.software_authenticator.is_some() {
            crate::host::audit_events::record_office_fixture_stage(
                session.0,
                if prepared.is_ok() {
                    "folder preparation succeeded"
                } else {
                    "folder preparation failed"
                },
            );
        }
        let prepared = prepared?;
        interactive
            .require_current()
            .map_err(|_| ApprovalDeclined)?;
        Ok(prepared.with_approved_apps(approved_apps))
    }

    /// ADR 0766 stage 1: open the next folder of the same protected collection
    /// from the key and approved apps of a live, hardware-approved folder
    /// session, with no new prompt. Anything that fails here ends the pending
    /// session, and the user can still unlock again with the key.
    #[expect(
        clippy::too_many_arguments,
        reason = "the folder boundary binds the launch, session, proof and presence separately"
    )]
    pub(super) fn prepare_unlocked_folder(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        migration: Option<MigratedDirectory>,
        dedicated: Option<&crate::documents::folder::DedicatedDirectory>,
        key: Arc<CollectionKey>,
        apps: Arc<BTreeMap<ProfileId, super::Mode>>,
    ) -> Result<PreparedFolder, FolderApprovalError> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let identity = request.intent.execution;
        if launch.execution() != identity
            || self.prompt_profile == identity.profile
            || request.intent.presence_profile != PresenceProfile::ConnectionMonitored
        {
            return Err(FolderApprovalError::Failed);
        }
        let resolved = self
            .catalog
            .resolve_folder(authority, &request, migration, false, dedicated)?;
        if resolved.collection() != key.identity() {
            return Err(FolderApprovalError::Failed);
        }
        let enrollment = resolved
            .ledger
            .current(request.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != request.intent.vault
            || recipient.principal != identity.principal
            || recipient.record_id != request.intent.credential
        {
            return Err(FolderApprovalError::Failed);
        }
        let session = request.attempt.session;
        let presence = (self.observe_presence)(
            authority,
            session,
            recipient,
            request.intent.presence_profile,
        )?;
        if presence.session != session
            || presence.recipient != recipient
            || presence.profile != request.intent.presence_profile
        {
            return Err(FolderApprovalError::Failed);
        }
        let prepared = resolved.prepare_unlocked(authority, session, &request.intent, key, apps)?;
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        Ok(prepared)
    }

    pub(super) fn prepare_unlocked_document(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        key: Arc<CollectionKey>,
    ) -> Result<Prepared, ApprovalDeclined> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let execution = request.intent.execution;
        if launch.execution() != execution
            || request.resume_checkpoint
            || request.intent.editor_mode().is_none()
            || request.intent.presence_profile != PresenceProfile::ConnectionMonitored
        {
            return Err(ApprovalDeclined);
        }
        let [resource] = request.intent.resources.as_slice() else {
            return Err(ApprovalDeclined);
        };
        let version = authority
            .pending_folder_open_version(request.attempt, request.deadline, &request.intent)
            .map_err(|_| ApprovalDeclined)?
            .ok_or(ApprovalDeclined)?;
        let target = DocumentTarget {
            session: request.attempt.session,
            vault: request.intent.vault,
            resource: *resource,
        };
        let resolved = self.catalog.resolve(&request.intent, target)?;
        let enrollment = resolved
            .ledger
            .current(request.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != target.vault
            || recipient.principal != execution.principal
            || recipient.record_id != request.intent.credential
            || !self
                .catalog
                .collection_app_scopes
                .get(&execution.profile)
                .is_some_and(|scope| scope.collections.contains(&resolved.collection))
        {
            return Err(ApprovalDeclined);
        }
        let has_owned_route = resolved.matches_owned_document(target, request.intent.credential);
        let prepared = Prepared::from_unlocked_folder(
            Binding {
                target,
                directories: resolved.directories,
                collection: resolved.collection,
                envelope: &resolved.envelope,
                store: resolved.store,
            },
            key,
            execution,
            request.intent.credential,
            &resolved.resource_name,
            version,
        )
        .map_err(|error| {
            if matches!(
                error,
                crate::documents::approval::Error::Document(DocumentError::StaleVersion)
            ) {
                let _ = authority.revoke_stale_open(target.session);
            }
            ApprovalDeclined
        })?;
        let prepared = if has_owned_route {
            prepared
                .with_collection_workspace()
                .map_err(|_| ApprovalDeclined)?
        } else {
            prepared
        };
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        Ok(prepared.with_storage_pins(resolved.storage_pins))
    }

    /// Run the export on a broker worker that owns the bound destination.
    /// The broker retires the one-use session after the worker has exited.
    pub fn run_export(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        destination: BoundExportDestination,
        version: VersionId,
        ticket: RequestId,
    ) -> State {
        let identity = launch.execution();
        let Some(stage_directory) = self
            .export_stage_directories
            .get(&destination.volume_serial())
        else {
            return State::Failed;
        };
        let interactive = request.interactive.clone();
        let [resource] = request.intent.resources.as_slice() else {
            return State::Failed;
        };
        let scope = ExportScope {
            vault: request.intent.vault,
            resource: *resource,
            version,
            destination: destination.id(),
        };
        let Ok((prepared, audit, _)) = self.approve(
            authority,
            launch,
            request,
            Purpose::Export(&destination, scope),
        ) else {
            return State::Failed;
        };
        if interactive.require_current().is_err() {
            return State::Failed;
        }
        let Ok(document) = prepared.activate(authority) else {
            return State::Failed;
        };
        let target = document.target();
        let receipt = ReceiptBinding {
            ticket,
            vault: target.vault,
            owner: ReceiptOwner {
                principal: identity.principal,
                logon: identity.logon,
                windows_session: identity.windows_session,
                logon_started: interactive.logon_started(),
            },
            resource: target.resource,
            version,
        };
        if audit.begin_export_receipt(receipt).is_err() {
            return State::Unconfirmed;
        }
        let Ok(admission) = audit.record_export_admission(target, identity.principal, version)
        else {
            return finish_receipt(&audit, receipt, State::Failed);
        };
        let (state, outcome) = match document.export(
            authority,
            identity,
            scope,
            || destination.create_private_stage(stage_directory),
            |stage| {
                stage.flush().map_err(ImportSourceError::Io)?;
                if interactive.require_current().is_err() {
                    return Err(ImportSourceError::Io(
                        std::io::ErrorKind::PermissionDenied.into(),
                    ));
                }
                Ok(())
            },
            |stage| destination.publish_export(stage),
        ) {
            Ok(()) => (State::Exported, ExportOutcome::Published),
            Err(OpenError::Delivery(ImportSourceError::ExportReleaseUnconfirmed(_))) => {
                (State::Unconfirmed, ExportOutcome::Unconfirmed)
            }
            Err(_) => (State::Failed, ExportOutcome::Failed),
        };
        if audit.record_export_outcome(admission, outcome).is_err() {
            crate::host::publish_audit_notice(
                target.vault,
                crate::audit_health::Notice::ExportOutcomeMissing,
            );
        }
        finish_receipt(&audit, receipt, state)
    }

    pub(super) fn run_restore(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        ticket: RequestId,
        mode: RestoreMode,
        mut keep_running: impl FnMut() -> bool,
    ) -> vault_protocol::broker::restore::State {
        use vault_core::storage::sqlite;
        use vault_protocol::broker::restore::State;
        let identity = launch.execution();
        let interactive = request.interactive.clone();
        let pending = match mode {
            RestoreMode::Existing(scope) => authority
                .pending_restore_review(request.attempt, request.deadline, &request.intent)
                .is_ok_and(|pending| pending == scope),
            RestoreMode::Deleted(scope) => authority
                .pending_deleted_restore_review(request.attempt, request.deadline, &request.intent)
                .is_ok_and(|pending| pending == scope),
        };
        if !pending {
            return State::Failed;
        }
        let Ok((prepared, audit, name)) = self.approve(
            authority,
            launch,
            request,
            Purpose::Change(DocumentChange::Restore(mode)),
        ) else {
            return State::Failed;
        };
        if !keep_running() || interactive.require_current().is_err() {
            return State::Declined;
        }
        let Ok(mut document) = prepared.activate(authority) else {
            return State::Declined;
        };
        let target = document.target();
        let receipt = DocumentChange::Restore(mode).receipt(
            ticket,
            ReceiptOwner {
                principal: identity.principal,
                logon: identity.logon,
                windows_session: identity.windows_session,
                logon_started: interactive.logon_started(),
            },
        );
        let admission = match mode {
            RestoreMode::Existing(scope) => {
                audit.record_restore_admission(target, identity.principal, scope, Some(receipt))
            }
            RestoreMode::Deleted(scope) => audit.record_deleted_restore_admission(
                target,
                identity.principal,
                scope,
                Some(receipt),
            ),
        };
        let admission = match admission {
            Ok(admission) => admission,
            Err(crate::auth::ledger::Error::DurabilityUnknown(_)) => return State::Unconfirmed,
            Err(_) => return State::Failed,
        };
        let check = || {
            if keep_running() && interactive.require_current().is_ok() {
                Ok(())
            } else {
                Err(std::io::ErrorKind::Interrupted.into())
            }
        };
        let before_publish = |fingerprint, version| {
            audit
                .prepare_restore_commit(&admission, fingerprint, version)
                .map_err(|_| std::io::Error::other("restore commit fingerprint could not be saved"))
        };
        let result = match mode {
            RestoreMode::Existing(scope) => {
                document.restore(authority, identity, scope, check, before_publish)
            }
            RestoreMode::Deleted(scope) => {
                document.restore_deleted(authority, identity, scope, &name, check, before_publish)
            }
        };
        let (state, outcome) = match result {
            Ok(saved) => (
                State::Committed(saved.version),
                RestoreOutcome::Committed(saved.version),
            ),
            Err(DocumentError::Storage(sqlite::Error::DurabilityUnknown(_))) => {
                (State::Unconfirmed, RestoreOutcome::Unconfirmed)
            }
            Err(_) => (State::Failed, RestoreOutcome::Failed),
        };
        if audit.record_restore_outcome(admission, outcome).is_err() {
            crate::host::publish_audit_notice(
                target.vault,
                crate::audit_health::Notice::RestoreOutcomeMissing,
            );
            return State::Unconfirmed;
        }
        state
    }

    pub(super) fn run_delete(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        ticket: RequestId,
        mut keep_running: impl FnMut() -> bool,
    ) -> vault_protocol::broker::delete::State {
        use vault_core::storage::sqlite;
        use vault_protocol::broker::delete::State;

        let identity = launch.execution();
        let interactive = request.interactive.clone();
        let Ok(scope) =
            authority.pending_delete_review(request.attempt, request.deadline, &request.intent)
        else {
            return State::Failed;
        };
        let Ok((prepared, audit, _)) = self.approve(
            authority,
            launch,
            request,
            Purpose::Change(DocumentChange::Delete(scope)),
        ) else {
            return State::Failed;
        };
        if !keep_running() || interactive.require_current().is_err() {
            return State::Declined;
        }
        let Ok(mut document) = prepared.activate(authority) else {
            return State::Declined;
        };
        let target = document.target();
        let receipt = DocumentChange::Delete(scope).receipt(
            ticket,
            ReceiptOwner {
                principal: identity.principal,
                logon: identity.logon,
                windows_session: identity.windows_session,
                logon_started: interactive.logon_started(),
            },
        );
        let admission =
            match audit.record_delete_admission(target, identity.principal, scope, Some(receipt)) {
                Ok(admission) => admission,
                Err(crate::auth::ledger::Error::DurabilityUnknown(_)) => return State::Unconfirmed,
                Err(_) => return State::Failed,
            };
        let check = || {
            if keep_running() && interactive.require_current().is_ok() {
                Ok(())
            } else {
                Err(std::io::ErrorKind::Interrupted.into())
            }
        };
        let before_publish = |fingerprint, version| {
            audit
                .prepare_delete_commit(&admission, fingerprint, version)
                .map_err(|_| std::io::Error::other("delete commit fingerprint could not be saved"))
        };
        let (state, outcome) =
            match document.delete_current(authority, identity, scope, check, before_publish) {
                Ok(_) => (State::Committed(scope.current), DeleteOutcome::Committed),
                Err(DocumentError::Storage(sqlite::Error::DurabilityUnknown(_))) => {
                    (State::Unconfirmed, DeleteOutcome::Unconfirmed)
                }
                Err(_) => (State::Failed, DeleteOutcome::Failed),
            };
        if audit.record_delete_outcome(admission, outcome).is_err() {
            crate::host::publish_audit_notice(
                target.vault,
                crate::audit_health::Notice::DeleteOutcomeMissing,
            );
            return State::Unconfirmed;
        }
        state
    }

    fn approve(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        purpose: Purpose<'_>,
    ) -> Result<(Prepared, Ledger, Name), ApprovalDeclined> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let identity = request.intent.execution;
        if launch.execution() != identity || self.prompt_profile == identity.profile {
            return Err(ApprovalDeclined);
        }
        let handoff = authority
            .pending_handoff_review(request.attempt, request.deadline, &request.intent)
            .map_err(|_| ApprovalDeclined)?;
        let preview = authority
            .pending_history_preview_review(request.attempt, request.deadline, &request.intent)
            .map_err(|_| ApprovalDeclined)?;
        let folder_version = authority
            .pending_folder_open_version(request.attempt, request.deadline, &request.intent)
            .map_err(|_| ApprovalDeclined)?;
        let metadata = request.intent.is_metadata_only();
        let mode = request
            .intent
            .editor_mode()
            .or_else(|| metadata.then_some(vault_protocol::broker::Mode::View));
        let valid_purpose = match purpose {
            Purpose::Document => {
                mode.is_some()
                    && !(handoff.is_some() && metadata)
                    && (preview.is_none()
                        || (mode == Some(vault_protocol::broker::Mode::View)
                            && !metadata
                            && handoff.is_none()))
            }
            Purpose::Export(..) => {
                request.intent.is_document_export() && handoff.is_none() && preview.is_none()
            }
            Purpose::Change(DocumentChange::Restore(_)) => {
                request.intent.is_document_restore() && handoff.is_none() && preview.is_none()
            }
            Purpose::Change(DocumentChange::Delete(_)) => {
                request.intent.is_document_delete() && handoff.is_none() && preview.is_none()
            }
        };
        if !valid_purpose
            || (request.resume_checkpoint
                && (!matches!(purpose, Purpose::Document)
                    || mode != Some(vault_protocol::broker::Mode::Edit)
                    || handoff.is_some()
                    || preview.is_some()
                    || identity.profile == crate::installed_policy::HOST_SNAPSHOT_PROFILE))
            || (folder_version.is_some()
                && (!matches!(purpose, Purpose::Document)
                    || metadata
                    || handoff.is_some()
                    || preview.is_some()))
        {
            return Err(ApprovalDeclined);
        }
        let [resource] = request.intent.resources.as_slice() else {
            return Err(ApprovalDeclined);
        };
        let target = DocumentTarget {
            session: request.attempt.session,
            vault: request.intent.vault,
            resource: *resource,
        };
        if identity.profile == crate::installed_policy::HOST_SNAPSHOT_PROFILE
            && (!matches!(purpose, Purpose::Document)
                || mode.is_none()
                || handoff.is_some()
                || preview.is_some()
                || metadata)
        {
            return Err(ApprovalDeclined);
        }
        let mut resolved = self.catalog.resolve(&request.intent, target)?;
        let collection_checkpoint = request.resume_checkpoint
            && folder_version.is_some()
            && self
                .catalog
                .collection_app_scopes
                .get(&identity.profile)
                .is_some_and(|scope| {
                    scope.folder_wide_edit && scope.collections.contains(&resolved.collection)
                })
            && resolved.matches_owned_document(target, request.intent.credential);
        let enrollment = resolved
            .ledger
            .current(request.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != target.vault
            || recipient.principal != identity.principal
            || recipient.record_id != request.intent.credential
            || resolved.collection.vault != target.vault
        {
            return Err(ApprovalDeclined);
        }

        let assertion_request = enrollment
            .request(request.attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;
        let ApprovalRequest {
            attempt,
            deadline: requested_deadline,
            intent,
            cancellation,
            workspace_name,
            resume_checkpoint,
            protected_initial_prompt,
            interactive,
        } = request;
        let pending = || {
            authority
                .validate_worker_attachment(target.session, identity)
                .is_ok()
        };
        let native_proof = || {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
            let launch = launch
                .for_profile(self.prompt_profile)
                .map_err(|_| ApprovalDeclined)?;
            let approval_deadline = requested_deadline.min(intent.expires_at);
            let deadline = Instant::now()
                + Duration::from_millis(u64::from(remaining(approval_deadline, authority.now())?));
            let child = self.start_initial_prompt(
                launch,
                (protected_initial_prompt && matches!(purpose, Purpose::Document)).then_some(
                    DesktopLabels {
                        application: &resolved.application_label,
                        folder: "Mexasafe vault",
                    },
                ),
                deadline,
                &|| pending() && interactive.require_current().is_ok(),
            )?;
            let now = authority.now();
            let verify_for_ms = remaining(approval_deadline, now)?;
            let binding = prompt::Binding {
                id: RequestId(id),
                session: target.session,
                challenge: attempt.challenge,
            };
            let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
            let (process, endpoint) = relay.launch_prompt(child).map_err(|_| ApprovalDeclined)?;
            let exchange = match purpose {
                Purpose::Export(destination, scope) => endpoint.exchange_export(
                    &prompt::export::Offer {
                        binding,
                        scope: prompt::export::Scope {
                            vault: scope.vault,
                            resource: scope.resource,
                            version: scope.version,
                            destination: scope.destination,
                            profile: identity.profile,
                            user_label: &resolved.user_label,
                            application_label: &resolved.application_label,
                            document_label: resolved.resource_name.as_str(),
                            destination_label: destination.display_path(),
                            verify_for_ms,
                        },
                        rp_id: assertion_request.rp_id(),
                        credential: assertion_request.credential_id(),
                        prf_input: assertion_request.prf_input(),
                    },
                    &enrollment,
                    deadline,
                    pending,
                ),
                Purpose::Change(change) => endpoint.exchange_document_change(
                    &prompt::document_change::Offer {
                        binding,
                        scope: prompt::document_change::Scope {
                            vault: target.vault,
                            resource: target.resource,
                            profile: identity.profile,
                            action: change.prompt_action(),
                            user_label: &resolved.user_label,
                            application_label: &resolved.application_label,
                            document_label: resolved.resource_name.as_str(),
                            verify_for_ms,
                        },
                        rp_id: assertion_request.rp_id(),
                        credential: assertion_request.credential_id(),
                        prf_input: assertion_request.prf_input(),
                    },
                    &enrollment,
                    deadline,
                    pending,
                ),
                Purpose::Document => {
                    let document = prompt::Scope {
                        vault: target.vault,
                        resource: target.resource,
                        profile: identity.profile,
                        mode: mode.ok_or(ApprovalDeclined)?,
                        user_label: &resolved.user_label,
                        application_label: &resolved.application_label,
                        resource_label: resolved.resource_name.as_str(),
                        workspace_name: workspace_name
                            .as_deref()
                            .filter(|name| *name != resolved.resource_name.as_str()),
                        verify_for_ms,
                        access_for_ms: remaining(intent.expires_at, now)?,
                    };
                    match (handoff, preview, folder_version) {
                        (_, Some(scope), _) => endpoint.exchange_history_preview(
                            &prompt::HistoryPreviewOffer {
                                document: prompt::Offer {
                                    binding,
                                    scope: document,
                                    rp_id: assertion_request.rp_id(),
                                    credential: assertion_request.credential_id(),
                                    prf_input: assertion_request.prf_input(),
                                },
                                retained: scope.retained,
                            },
                            &enrollment,
                            deadline,
                            pending,
                        ),
                        (Some((source_profile, version)), None, _) => endpoint.exchange_handoff(
                            &prompt::handoff::Offer {
                                binding,
                                scope: prompt::handoff::Scope {
                                    document,
                                    source_profile,
                                    source_label: self
                                        .catalog
                                        .applications
                                        .get(&source_profile)
                                        .ok_or(ApprovalDeclined)?,
                                    version,
                                },
                                rp_id: assertion_request.rp_id(),
                                credential: assertion_request.credential_id(),
                                prf_input: assertion_request.prf_input(),
                            },
                            &enrollment,
                            deadline,
                            pending,
                        ),
                        (None, None, Some(version)) if !resume_checkpoint => endpoint
                            .exchange_versioned_open(
                                &prompt::VersionedOpenOffer {
                                    document: prompt::Offer {
                                        binding,
                                        scope: document,
                                        rp_id: assertion_request.rp_id(),
                                        credential: assertion_request.credential_id(),
                                        prf_input: assertion_request.prf_input(),
                                    },
                                    version,
                                },
                                &enrollment,
                                deadline,
                                pending,
                            ),
                        (None, None, _) => {
                            let offer = prompt::Offer {
                                binding,
                                scope: document,
                                rp_id: assertion_request.rp_id(),
                                credential: assertion_request.credential_id(),
                                prf_input: assertion_request.prf_input(),
                            };
                            if metadata {
                                endpoint.exchange_metadata(&offer, &enrollment, deadline, pending)
                            } else if resume_checkpoint {
                                endpoint.exchange_checkpoint(&offer, &enrollment, deadline, pending)
                            } else {
                                endpoint.exchange(&offer, &enrollment, deadline, pending)
                            }
                        }
                    }
                }
            };
            let proof = match exchange {
                Err(crate::ipc::windows::endpoint::prompt::Error::ChangeApplication)
                    if matches!(purpose, Purpose::Document)
                        && !metadata
                        && !resume_checkpoint
                        && handoff.is_none()
                        && preview.is_none() =>
                {
                    authority
                        .request_application_change(target.session)
                        .map_err(|_| ApprovalDeclined)?;
                    return Err(ApprovalDeclined);
                }
                result => result
                    .map_err(|_| ApprovalDeclined)?
                    .ok_or(ApprovalDeclined)?,
            };
            // Permit the one-shot client to consume its receipt before closing the job.
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            Ok(proof)
        };
        #[cfg(test)]
        let media_fixture = !metadata
            && matches!(purpose, Purpose::Document)
            && (mode == Some(vault_protocol::broker::Mode::View)
                || (mode == Some(vault_protocol::broker::Mode::Edit)
                    && crate::host::installed::media_save_fixture_enabled()))
            && handoff.is_none()
            && preview.is_none()
            && folder_version.is_none()
            && crate::host::installed::permits_media_fixture_approval(
                target.vault,
                target.resource,
                identity.profile,
            );
        #[cfg(test)]
        let fixture_authenticator = self.software_authenticator.as_ref().filter(|_| {
            media_fixture
                || ((metadata && matches!(purpose, Purpose::Document)
                    || matches!(purpose, Purpose::Change(DocumentChange::Restore(_))))
                    && crate::host::installed::setup_layout_fixture_enabled())
                || (metadata
                    && matches!(purpose, Purpose::Document)
                    && target.resource == vault_protocol::ResourceId([0x08; 16])
                    && crate::host::installed::folder_first_fixture_root().is_some_and(|root| {
                        root.join("enable-collection-rollback-fixture").is_file()
                    }))
        });
        #[cfg(test)]
        let proof = if let Some(authenticator) = fixture_authenticator {
            let proof = authenticator
                .lock()
                .map_err(|_| ApprovalDeclined)?
                .verify_fixture_approval(
                    authority,
                    &enrollment,
                    attempt.challenge,
                    &assertion_request,
                )
                .ok_or(ApprovalDeclined)?;
            if media_fixture {
                crate::host::audit_events::record_office_fixture_stage(
                    target.session.0,
                    "media software-key approval verified",
                );
            }
            proof
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;

        if !pending() || interactive.require_current().is_err() {
            return Err(ApprovalDeclined);
        }
        let presence = (self.observe_presence)(
            authority,
            target.session,
            proof.recipient(),
            intent.presence_profile,
        )?;
        let binding = Binding {
            target,
            directories: resolved.directories,
            collection: resolved.collection,
            envelope: &resolved.envelope,
            store: resolved.store,
        };
        let name = resolved.resource_name.as_str();
        let prepared = match purpose {
            Purpose::Export(_, scope) => Prepared::verify_export(
                authority,
                identity,
                binding,
                &mut resolved.ledger,
                proof,
                presence,
                ExportDocument { scope, name },
            ),
            Purpose::Change(DocumentChange::Restore(RestoreMode::Existing(scope))) => {
                Prepared::verify_restore(
                    authority,
                    identity,
                    binding,
                    &mut resolved.ledger,
                    proof,
                    presence,
                    RestoreDocument { scope, name },
                )
            }
            Purpose::Change(DocumentChange::Restore(RestoreMode::Deleted(scope))) => {
                Prepared::verify_deleted_restore(
                    authority,
                    identity,
                    binding,
                    &mut resolved.ledger,
                    proof,
                    presence,
                    DeletedRestoreDocument {
                        scope,
                        name: &resolved.resource_name,
                    },
                )
            }
            Purpose::Change(DocumentChange::Delete(scope)) => Prepared::verify_delete(
                authority,
                identity,
                binding,
                &mut resolved.ledger,
                proof,
                presence,
                DeleteDocument { scope, name },
            ),
            Purpose::Document if metadata => Prepared::verify_metadata(
                authority,
                identity,
                binding,
                &mut resolved.ledger,
                proof,
                presence,
                name,
            ),
            Purpose::Document => match preview {
                Some(scope) => Prepared::verify_history_preview(
                    authority,
                    identity,
                    binding,
                    &mut resolved.ledger,
                    proof,
                    presence,
                    (scope, name),
                ),
                None => Prepared::verify_named(
                    authority,
                    identity,
                    binding,
                    &mut resolved.ledger,
                    proof,
                    presence,
                    name,
                ),
            },
        }
        .map_err(|_| ApprovalDeclined)?;
        let prepared = if resume_checkpoint {
            prepared
                .select_edit_checkpoint(collection_checkpoint)
                .map_err(|failure| {
                    let reason = if failure.integrity_failed() {
                        RevokeReason::DocumentIntegrityFailed
                    } else if matches!(
                        failure,
                        crate::documents::DocumentError::CheckpointUnavailable
                    ) {
                        RevokeReason::CheckpointUnavailable
                    } else {
                        RevokeReason::VerificationFailed
                    };
                    let _ = authority.revoke(target.session, reason);
                    ApprovalDeclined
                })?
        } else {
            prepared
        };
        let prepared = if metadata {
            let collection = resolved.collection;
            let permissions = self
                .catalog
                .vaults
                .get(&collection.vault)
                .and_then(|paths| {
                    paths.history_grants.get(&(
                        identity.principal,
                        collection.collection,
                        collection.key_id,
                    ))
                })
                .copied()
                .unwrap_or_default();
            prepared.with_history_permissions(permissions)
        } else {
            prepared
        };
        Ok((
            prepared.with_storage_pins(resolved.storage_pins),
            resolved.ledger,
            resolved.resource_name,
        ))
    }
}

fn finish_receipt(audit: &Ledger, binding: ReceiptBinding, state: State) -> State {
    match audit.complete_export_receipt(binding, state) {
        Ok(()) => state,
        Err(_) => State::Unconfirmed,
    }
}

fn remaining(deadline: u64, now: u64) -> Result<u32, ApprovalDeclined> {
    match u32::try_from(deadline.saturating_sub(now)) {
        Ok(value) if value != 0 => Ok(value),
        _ => Err(ApprovalDeclined),
    }
}
