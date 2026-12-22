//! Obtain fresh hardware approval and publish a reviewed history action.

use std::time::{Duration, Instant};

use vault_core::storage::sqlite;
use vault_protocol::{Operation, RequestId, prompt};

use crate::auth::ledger::{HistoryAuditAction, HistoryOutcome};
use crate::coordinator::{
    ApprovalIntent, CollectionRestoreScope, HistoryMaintenanceScope, HistoryPurgeScope,
    PublishError, RetentionChangeScope,
};
use crate::sessions::PresenceProfile;

use super::{
    CancellationRelay, Coordinator, InteractiveSession, LaunchIdentity, Provider, SuspendedProcess,
    remaining,
};

#[derive(Debug, Eq, PartialEq)]
pub(in crate::host::broker) enum RetentionFailure {
    Denied,
    Declined,
    Unavailable,
    StaleReview,
    Unconfirmed,
    Busy,
}

pub(in crate::host::broker) enum HistoryRequest {
    Change(RetentionChangeScope),
    Purge(HistoryPurgeScope, sqlite::HistoryRetirementLease),
    Restore(CollectionRestoreScope),
}

// One value lives on the stack of one maintenance call.
#[allow(clippy::large_enum_variant)]
enum StagedHistoryAction<'store> {
    Change(sqlite::PreparedRetentionChange<'store>),
    Purge(sqlite::PreparedHistoryRetirement<'store>),
    Restore(sqlite::PreparedCollectionRestore<'store>),
}

impl Provider {
    pub(in crate::host::broker) fn maintain_history(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: HistoryRequest,
        presence_profile: PresenceProfile,
        interactive: InteractiveSession,
        deadline: u64,
    ) -> Result<(), RetentionFailure> {
        use RetentionFailure::*;

        let execution = launch.execution();
        let (scope, lease) = match request {
            HistoryRequest::Change(scope) => (HistoryMaintenanceScope::Change(scope), None),
            HistoryRequest::Purge(scope, lease) => {
                (HistoryMaintenanceScope::Purge(scope), Some(lease))
            }
            HistoryRequest::Restore(scope) => (HistoryMaintenanceScope::Restore(scope), None),
        };
        let binding = scope.binding();
        interactive.require_current().map_err(|_| Denied)?;
        let (attempt, cancellation) = authority
            .begin_history_maintenance(deadline, execution, scope)
            .map_err(|error| match error {
                crate::coordinator::Error::Denied(_) => Denied,
                _ => Unavailable,
            })?;
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .require_history_maintenance(attempt, execution)
                    .is_ok()
        };
        let result = (|| {
            let intent = ApprovalIntent {
                execution: binding.source_execution,
                vault: binding.collection.vault,
                resources: vec![binding.source.resource],
                operations: vec![Operation::BrowseMetadata],
                credential: binding.credential,
                presence_profile,
                expires_at: deadline,
            };
            let mut resolved = match lease {
                Some(lease) => {
                    self.catalog
                        .resolve_history_retirement(&intent, binding.source, lease)
                }
                None => self.catalog.resolve(&intent, binding.source),
            }
            .map_err(|_| Denied)?;
            if resolved.collection != binding.collection || !current() {
                return Err(Denied);
            }
            let enrollment = resolved
                .ledger
                .current(binding.credential)
                .map_err(|_| Denied)?;
            let recipient = enrollment.credential.recipient();
            if recipient.principal != execution.principal
                || recipient.vault != binding.collection.vault
                || recipient.record_id != binding.credential
            {
                return Err(Denied);
            }
            let assertion = enrollment
                .request(attempt.challenge())
                .map_err(|_| Denied)?;
            let native_proof = || {
                let mut id = [0; 16];
                getrandom::fill(&mut id).map_err(|_| Unavailable)?;
                let launch = launch
                    .for_profile(self.prompt_profile)
                    .map_err(|_| Unavailable)?;
                let child = SuspendedProcess::start_approval(
                    launch,
                    &self.executable,
                    &self.workspace_parent,
                )
                .map_err(|_| Unavailable)?;
                if !current() {
                    return Err(Denied);
                }
                let relay = CancellationRelay::new(cancellation).map_err(|_| Unavailable)?;
                let (process, endpoint) = relay.launch_prompt(child).map_err(|_| Unavailable)?;
                let verify_for_ms = remaining(deadline, authority.now()).map_err(|_| Denied)?;
                let end = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
                let proof = endpoint
                    .exchange_document_change(
                        &prompt::document_change::Offer {
                            binding: prompt::Binding {
                                id: RequestId(id),
                                session: attempt.session(),
                                challenge: attempt.challenge(),
                            },
                            scope: prompt::document_change::Scope {
                                vault: binding.collection.vault,
                                resource: binding.source.resource,
                                profile: binding.source_execution.profile,
                                action: prompt_action(scope)?,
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
                    .map_err(|_| Unavailable)?
                    .ok_or(Declined)?;
                process
                    .wait_for_exit(
                        Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
                    )
                    .map_err(|_| Unavailable)?;
                Ok(proof)
            };
            #[cfg(test)]
            let fixture_authenticator = self.software_authenticator.as_ref().filter(|_| {
                matches!(scope, HistoryMaintenanceScope::Restore(_))
                    && crate::host::installed::folder_first_fixture_root().is_some_and(|root| {
                        root.join("enable-collection-rollback-fixture").is_file()
                    })
            });
            #[cfg(test)]
            let proof = if let Some(authenticator) = fixture_authenticator {
                authenticator
                    .lock()
                    .map_err(|_| Unavailable)?
                    .verify_fixture_approval(
                        authority,
                        &enrollment,
                        attempt.challenge(),
                        &assertion,
                    )
                    .ok_or(Declined)?
            } else {
                native_proof()?
            };
            #[cfg(not(test))]
            let proof = native_proof()?;
            if !current() {
                return Err(Denied);
            }
            let durable = resolved
                .ledger
                .accept(attempt.challenge(), proof)
                .map_err(|_| Denied)?;
            let presence =
                (self.observe_presence)(authority, attempt.session(), recipient, presence_profile)
                    .map_err(|_| Denied)?;
            let approval = authority
                .verify_history_maintenance(attempt, execution, &durable, &presence)
                .map_err(|_| Denied)?;
            let key = durable
                .into_recipient_key()
                .and_then(|recipient| {
                    recipient.unwrap_collection(binding.collection, &resolved.envelope)
                })
                .map_err(|_| Denied)?;
            let present = || {
                (self.observe_presence)(authority, attempt.session(), recipient, presence_profile)
            };
            let active = || current() && present().is_ok();
            let (change, audit) = match scope {
                HistoryMaintenanceScope::Change(scope) => {
                    let change = resolved
                        .store
                        .stage_retention_change(&key, scope.expected, scope.minimum_revisions)
                        .map_err(staging_failure)?;
                    let revision = scope.expected.revision.checked_add(1).ok_or(Unavailable)?;
                    (
                        StagedHistoryAction::Change(change),
                        HistoryAuditAction::ChangeRetention {
                            revision,
                            minimum: scope.minimum_revisions,
                        },
                    )
                }
                HistoryMaintenanceScope::Purge(scope) => {
                    let change = resolved
                        .store
                        .stage_history_retirement(&key, scope.review, scope.retain_from, active)
                        .map_err(staging_failure)?;
                    (
                        StagedHistoryAction::Purge(change),
                        HistoryAuditAction::Purge {
                            oldest: scope.review.oldest.sequence,
                            retain_from: scope.retain_from.sequence,
                        },
                    )
                }
                HistoryMaintenanceScope::Restore(scope) => {
                    let change = crate::documents::restore::prepare_collection_restore(
                        &mut resolved.store,
                        &key,
                        scope,
                        active,
                    )
                    .map_err(staging_failure)?;
                    (
                        StagedHistoryAction::Restore(change),
                        HistoryAuditAction::RestoreCollection {
                            current: scope.current.sequence,
                            retained: scope.retained.sequence,
                        },
                    )
                }
            };
            if !current() {
                return Err(Denied);
            }
            let presence = match &change {
                StagedHistoryAction::Change(_) => presence,
                StagedHistoryAction::Purge(_) | StagedHistoryAction::Restore(_) => {
                    present().map_err(|_| Denied)?
                }
            };
            let admission = resolved
                .ledger
                .record_history_admission(
                    attempt.session(),
                    binding.collection,
                    execution.principal,
                    audit,
                )
                .map_err(|_| Unavailable)?;
            let result = interactive
                .require_current()
                .map_err(|_| Denied)
                .and_then(|()| {
                    let committed = match change {
                        StagedHistoryAction::Change(staged) => authority
                            .commit_retention_change(approval, staged, &presence)
                            .map(|_| ()),
                        StagedHistoryAction::Purge(staged) => authority
                            .commit_history_purge(approval, staged, &presence)
                            .map(|_| ()),
                        StagedHistoryAction::Restore(staged) => authority
                            .commit_collection_restore(approval, staged, &presence)
                            .map(|_| ()),
                    };
                    committed.map_err(|error| match error {
                        PublishError::Authority(_) => Denied,
                        PublishError::Storage(sqlite::Error::DurabilityUnknown(_)) => Unconfirmed,
                        PublishError::Storage(_) => Unavailable,
                    })
                });
            let outcome = match &result {
                Ok(()) => HistoryOutcome::Committed,
                Err(Unconfirmed) => HistoryOutcome::Unconfirmed,
                Err(_) => HistoryOutcome::Failed,
            };
            if resolved
                .ledger
                .record_history_outcome(admission, outcome)
                .is_err()
            {
                crate::host::publish_audit_notice(
                    binding.collection.vault,
                    crate::audit_health::Notice::HistoryOutcomeMissing,
                );
                return Err(Unconfirmed);
            }
            #[cfg(test)]
            if result.is_ok() && fixture_authenticator.is_some() {
                crate::host::audit_events::record_office_fixture_stage(
                    attempt.session().0,
                    "mounted collection rollback committed",
                );
            }
            result
        })();
        if result.is_err() {
            let _ = authority.cancel_history_maintenance(attempt);
        }
        result
    }
}

fn prompt_action(
    scope: HistoryMaintenanceScope,
) -> Result<prompt::document_change::Action, RetentionFailure> {
    use prompt::document_change::Action;
    Ok(match scope {
        HistoryMaintenanceScope::Change(scope) => Action::ChangeRetention {
            collection: scope.binding.collection.collection,
            previous_minimum: scope.expected.minimum_revisions,
            proposed_minimum: scope.minimum_revisions,
        },
        HistoryMaintenanceScope::Purge(scope) => Action::PurgeHistory {
            collection: scope.binding.collection.collection,
            oldest: scope.review.oldest.sequence,
            current: scope.review.current.sequence,
            retain_from: scope.retain_from.sequence,
            minimum: scope
                .review
                .rule
                .minimum_revisions
                .ok_or(RetentionFailure::Denied)?,
        },
        HistoryMaintenanceScope::Restore(scope) => Action::RestoreCollection {
            collection: scope.binding.collection.collection,
            current: scope.current.sequence,
            retained: scope.retained.sequence,
        },
    })
}

fn staging_failure(error: sqlite::Error) -> RetentionFailure {
    match error {
        sqlite::Error::Conflict
        | sqlite::Error::RetentionRequired
        | sqlite::Error::HistoryRetired => RetentionFailure::StaleReview,
        sqlite::Error::MaintenanceCancelled => RetentionFailure::Denied,
        sqlite::Error::CollectionBusy => RetentionFailure::Busy,
        sqlite::Error::Sqlite(cause)
            if matches!(
                cause.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ) =>
        {
            RetentionFailure::Busy
        }
        _ => RetentionFailure::Unavailable,
    }
}
