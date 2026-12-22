use std::io;

use vault_protocol::broker::restore::State;

use crate::{
    auth::ledger::windows_key, coordinator::PublishError,
    documents::endpoint::workspace::windows::winfsp::native::protected_mount::MountedFileRestore,
    ipc::windows::service_user_sid, windows_security::pin_service_directory,
};

use super::*;

impl Provider {
    pub(in crate::host::broker) fn run_protected_restore(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        interactive: InteractiveSession,
        restore: MountedFileRestore,
        deadline: u64,
    ) -> State {
        let scope = restore.scope;
        let caller = launch.execution();
        // A fixed label for the audit log: the last step reached, never a path.
        let mut stage = "begin";
        let Ok((attempt, cancellation)) =
            authority.begin_protected_restore(deadline, caller, scope)
        else {
            publish_restore_failure(caller, scope, stage);
            return State::Failed;
        };
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .require_protected_restore(attempt, caller, scope)
                    .is_ok()
        };
        let result = (|| {
            stage = "assignment";
            let paths = self
                .catalog
                .vaults
                .get(&scope.collection.vault)
                .ok_or(State::Failed)?;
            let assignment = paths
                .first_imports
                .get(&scope.collection.collection)
                .ok_or(State::Failed)?;
            if assignment.collection != scope.collection
                || assignment.operator != caller.principal
                || assignment.resource != scope.mount.resource
                || restore.review.digest() != scope.review
                || !current()
            {
                return Err(State::Failed);
            }
            let whole_folder = restore.review.whole_folder();
            if whole_folder
                && !paths
                    .history_grants
                    .get(&(
                        caller.principal,
                        scope.collection.collection,
                        scope.collection.key_id,
                    ))
                    .is_some_and(|grant| grant.restore_collection)
            {
                return Err(State::Declined);
            }
            stage = "ledger";
            let owner = service_user_sid().map_err(|_| State::Failed)?;
            let _pin = pin_service_directory(&paths.ledger_directory, &owner)
                .map_err(|_| State::Failed)?;
            let mut ledger = windows_key::open(&paths.ledger_directory, scope.collection.vault)
                .map_err(|_| State::Failed)?;
            // The policy keeps naming the original key after a replacement.
            if !ledger.resolves_to(assignment.operator, assignment.credential, scope.credential) {
                return Err(State::Failed);
            }
            let enrollment = ledger
                .current(scope.credential)
                .map_err(|_| State::Failed)?;
            let request = enrollment
                .request(attempt.challenge)
                .map_err(|_| State::Failed)?;
            let recipient = enrollment.credential.recipient();
            stage = "user";
            let user = self
                .catalog
                .users
                .get(&caller.principal)
                .ok_or(State::Failed)?;
            let path = restore.path.to_str().ok_or(State::Failed)?;
            stage = "approval";
            let native_proof = || {
                let mut id = [0; 16];
                getrandom::fill(&mut id).map_err(|_| State::Failed)?;
                let verify_for_ms =
                    remaining(deadline, authority.now()).map_err(|_| State::Declined)?;
                let end = Instant::now() + Duration::from_millis(verify_for_ms.into());
                let prompt_launch = launch
                    .for_profile(self.prompt_profile)
                    .map_err(|_| State::Failed)?;
                let child = SuspendedProcess::start_approval(
                    prompt_launch,
                    &self.executable,
                    &self.workspace_parent,
                )
                .map_err(|_| State::Failed)?;
                if !current() {
                    return Err(State::Declined);
                }
                let relay = CancellationRelay::new(cancellation).map_err(|_| State::Failed)?;
                let (process, endpoint) = relay.launch_prompt(child).map_err(|_| State::Failed)?;
                let proof = endpoint
                    .exchange_document_change(
                        &prompt::document_change::Offer {
                            binding: prompt::Binding {
                                id: RequestId(id),
                                session: attempt.session,
                                challenge: attempt.challenge,
                            },
                            scope: prompt::document_change::Scope {
                                vault: scope.collection.vault,
                                resource: scope.mount.resource,
                                profile: caller.profile,
                                action: if restore.review.path
                                    == vault_protocol::broker::protected_history::COPY_FOLDER
                                {
                                    prompt::document_change::Action::CopyCollection {
                                        collection: scope.collection.collection,
                                        current: restore.review.current.sequence,
                                        retained: restore.review.retained.sequence,
                                    }
                                } else if whole_folder {
                                    prompt::document_change::Action::RestoreCollection {
                                        collection: scope.collection.collection,
                                        current: restore.review.current.sequence,
                                        retained: restore.review.retained.sequence,
                                    }
                                } else {
                                    prompt::document_change::Action::RestoreProtectedFile {
                                        collection: scope.collection.collection,
                                        current: restore.review.current.sequence,
                                        retained: restore.review.retained.sequence,
                                    }
                                },
                                user_label: user,
                                application_label: path,
                                document_label: if whole_folder {
                                    "Protected folder"
                                } else {
                                    "Protected file"
                                },
                                verify_for_ms,
                            },
                            rp_id: request.rp_id(),
                            credential: request.credential_id(),
                            prf_input: request.prf_input(),
                        },
                        &enrollment,
                        end,
                        current,
                    )
                    .map_err(|_| State::Failed)?
                    .ok_or(State::Declined)?;
                process
                    .wait_for_exit(
                        Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
                    )
                    .map_err(|_| State::Failed)?;
                Ok(proof)
            };
            #[cfg(test)]
            let proof = if let Some(fixture) = &self.software_authenticator {
                fixture
                    .lock()
                    .map_err(|_| State::Failed)?
                    .verify_fixture_approval(authority, &enrollment, attempt.challenge, &request)
                    .ok_or(State::Declined)?
            } else {
                native_proof()?
            };
            #[cfg(not(test))]
            let proof = native_proof()?;
            if !current() {
                return Err(State::Declined);
            }
            stage = "accept";
            let durable = ledger
                .accept(attempt.challenge, proof)
                .map_err(|_| State::Failed)?;
            let present = || {
                (self.observe_presence)(
                    authority,
                    attempt.session,
                    recipient,
                    PresenceProfile::ConnectionMonitored,
                )
            };
            present().map_err(|_| State::Declined)?;

            stage = "admission";
            if whole_folder {
                use crate::auth::ledger::{HistoryAuditAction, HistoryOutcome};
                let admission = ledger
                    .record_history_admission(
                        attempt.session,
                        scope.collection,
                        caller.principal,
                        HistoryAuditAction::RestoreCollection {
                            current: restore.review.current.sequence,
                            retained: restore.review.retained.sequence,
                        },
                    )
                    .map_err(|_| State::Failed)?;
                stage = "apply-folder";
                let result = restore.apply_folder(current, |change| {
                    interactive
                        .require_current()
                        .map_err(|_| DocumentError::InvalidLocation)?;
                    let presence = present().map_err(|_| DocumentError::InvalidLocation)?;
                    authority
                        .publish_protected_restore(
                            attempt,
                            caller,
                            scope,
                            &durable,
                            &presence,
                            || change.publish(),
                        )
                        .map_err(|err| match err {
                            PublishError::Authority(error) => DocumentError::Authority(error),
                            PublishError::Storage(error) => DocumentError::Storage(error),
                        })
                });
                let (reply, outcome) = match result {
                    Ok(head) => (
                        State::Committed(vault_protocol::VersionId(head.root.revision)),
                        HistoryOutcome::Committed,
                    ),
                    Err(DocumentError::Storage(
                        vault_core::storage::sqlite::Error::DurabilityUnknown(_),
                    )) => (State::Unconfirmed, HistoryOutcome::Unconfirmed),
                    Err(_) => (State::Failed, HistoryOutcome::Failed),
                };
                if ledger.record_history_outcome(admission, outcome).is_err() {
                    crate::host::publish_audit_notice(
                        scope.collection.vault,
                        crate::audit_health::Notice::HistoryOutcomeMissing,
                    );
                    return Err(State::Unconfirmed);
                }
                return Ok(reply);
            }
            let target = DocumentTarget {
                session: attempt.session,
                resource: restore.review.resource,
                vault: scope.collection.vault,
            };
            let admission = if restore.review.deleted {
                ledger.record_deleted_restore_admission(
                    target,
                    caller.principal,
                    DeletedRestoreScope {
                        vault: target.vault,
                        resource: target.resource,
                        retained: restore.review.retained_version,
                        removed: restore.review.base_version,
                    },
                    None,
                )
            } else {
                ledger.record_restore_admission(
                    target,
                    caller.principal,
                    RestoreScope {
                        vault: target.vault,
                        resource: target.resource,
                        retained: restore.review.retained_version,
                        current: restore.review.base_version,
                    },
                    None,
                )
            }
            .map_err(|_| State::Failed)?;
            stage = "apply";
            let result = restore.apply(
                || {
                    if current() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::Interrupted.into())
                    }
                },
                |write, pending| {
                    interactive
                        .require_current()
                        .map_err(|_| DocumentError::InvalidLocation)?;
                    let presence = present().map_err(|_| DocumentError::InvalidLocation)?;
                    authority
                        .publish_protected_restore(
                            attempt,
                            caller,
                            scope,
                            &durable,
                            &presence,
                            || write.publish(pending),
                        )
                        .map_err(|err| match err {
                            PublishError::Authority(error) => DocumentError::Authority(error),
                            PublishError::Storage(error) => DocumentError::Storage(error),
                        })
                },
            );
            let (reply, outcome) = match result {
                Ok(saved) => (
                    State::Committed(saved.version),
                    RestoreOutcome::Committed(saved.version),
                ),
                Err(DocumentError::Storage(
                    vault_core::storage::sqlite::Error::DurabilityUnknown(_),
                )) => (State::Unconfirmed, RestoreOutcome::Unconfirmed),
                Err(error) => {
                    stage = match error {
                        DocumentError::Authority(_) => "apply-authority",
                        DocumentError::Storage(_) => "apply-storage",
                        DocumentError::InvalidLocation => "apply-location",
                        _ => "apply-other",
                    };
                    (State::Failed, RestoreOutcome::Failed)
                }
            };
            if ledger.record_restore_outcome(admission, outcome).is_err() {
                crate::host::publish_audit_notice(
                    target.vault,
                    crate::audit_health::Notice::RestoreOutcomeMissing,
                );
                return Err(State::Unconfirmed);
            }
            Ok(reply)
        })();
        let _ = authority.cancel_protected_restore(attempt, scope);
        let state = result.unwrap_or_else(|reply| reply);
        if state == State::Failed {
            publish_restore_failure(caller, scope, stage);
        }
        state
    }
}

fn publish_restore_failure(
    caller: crate::sessions::ExecutionIdentity,
    scope: crate::coordinator::ProtectedRestoreScope,
    stage: &str,
) {
    crate::host::audit_events::publish_workspace_lifecycle_failure(
        caller.profile,
        scope.mount.session,
        &format!("protected-file-restore {stage}"),
        None,
    );
}
