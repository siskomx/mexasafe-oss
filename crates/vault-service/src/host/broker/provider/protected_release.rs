use std::{
    cell::Cell,
    io,
    sync::Arc,
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
};

use sha2::{Digest, Sha256};
use vault_protocol::broker::protected_release::State;

use crate::{
    auth::ledger::{Ledger, ReleasePhase, ReleaseReceipt, windows_key},
    coordinator::ProtectedRestoreScope,
    documents::{
        endpoint::workspace::windows::winfsp::native::protected_mount::MountedStopReview,
        protected_folder::{
            EncryptedStopStage, ProtectedStore, bind_stop_destination, directory_identity,
            stop_stage_path,
        },
    },
    host::{
        broker::{APPROVAL_MS, catalog::open_document_store},
        installed::protected_policy::retire_published_folder,
    },
    ipc::windows::service_user_sid,
    windows_security::pin_service_directory,
};

use super::*;

pub(in crate::host::broker) struct Unmount {
    pub(in crate::host::broker) review: Arc<MountedStopReview>,
    pub(in crate::host::broker) complete: SyncSender<bool>,
}

pub(in crate::host::broker) enum ReleaseSource {
    Mounted(Arc<MountedStopReview>),
    Published {
        vault: vault_protocol::VaultId,
        collection: [u8; 16],
        path: PathBuf,
    },
}

impl Provider {
    pub(in crate::host::broker) fn run_protected_release(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        interactive: InteractiveSession,
        source: ReleaseSource,
        ticket: RequestId,
        unmount: SyncSender<Unmount>,
    ) -> State {
        // A fixed label for the audit log: the last step reached, never a path.
        let step = Cell::new("assignment");
        let os_error = Cell::new(None);
        let session = match &source {
            ReleaseSource::Mounted(review) => review.source.mount.session,
            ReleaseSource::Published { .. } => SessionId([0; 16]),
        };
        let profile = launch.execution().profile;
        let state = self
            .release_with_approval(
                authority,
                launch,
                interactive,
                source,
                ticket,
                unmount,
                &step,
                &os_error,
            )
            .unwrap_or_else(|result| result);
        if matches!(state, State::Failed | State::Published) {
            crate::host::audit_events::publish_workspace_lifecycle_failure(
                profile,
                session,
                &format!("protected-folder-release {} {state:?}", step.get()),
                os_error.get(),
            );
        }
        state
    }

    #[allow(clippy::too_many_arguments)]
    fn release_with_approval(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        interactive: InteractiveSession,
        source: ReleaseSource,
        ticket: RequestId,
        unmount: SyncSender<Unmount>,
        step: &Cell<&'static str>,
        os_error: &Cell<Option<u32>>,
    ) -> Result<State, State> {
        let caller = launch.execution();
        let (vault, collection, original) = match &source {
            ReleaseSource::Mounted(review) => (
                review.source.collection.vault,
                review.source.collection.collection,
                &review.path,
            ),
            ReleaseSource::Published {
                vault,
                collection,
                path,
            } => (*vault, *collection, path),
        };
        let paths = self.catalog.vaults.get(&vault).ok_or(State::Failed)?;
        let assignment = paths
            .first_imports
            .get(&collection)
            .filter(|assignment| assignment.operator == caller.principal)
            .ok_or(State::Failed)?;
        step.set("ledger");
        let owner = service_user_sid().map_err(|_| State::Failed)?;
        let _pin =
            pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| State::Failed)?;
        let mut ledger =
            windows_key::open(&paths.ledger_directory, vault).map_err(|_| State::Failed)?;
        let path = original.to_str().ok_or(State::Failed)?;
        step.set("destination");
        let destination = launch
            .with_operator(|| bind_stop_destination(original))
            .map_err(|_| State::Failed)?
            .map_err(|_| State::Failed)?;
        step.set("existing-release");
        let existing = ledger
            .protected_release(assignment.collection)
            .map_err(|_| State::Failed)?;
        let path_digest: [u8; 32] = Sha256::digest(path.as_bytes()).into();
        let (scope, files, bytes, previous) = match &source {
            ReleaseSource::Mounted(review) => {
                let scope = review.source;
                step.set("mounted-review");
                if assignment.collection != scope.collection
                    // The policy keeps naming the original key after a replacement.
                    || !ledger.resolves_to(assignment.operator, assignment.credential, scope.credential)
                    || assignment.resource != scope.mount.resource
                    || scope.review != review.tree.digest(path)
                    || existing.is_some()
                {
                    return Err(State::Failed);
                }
                destination
                    .require_same_volume(&self.workspace_parent, &owner)
                    .map_err(|_| State::Failed)?;
                (scope, review.tree.files, review.tree.bytes, None)
            }
            ReleaseSource::Published { .. } => {
                step.set("published-receipt");
                let mut receipt = existing
                    .filter(|receipt| receipt.path_digest == path_digest)
                    .ok_or(State::Failed)?;
                let identity = match receipt.phase {
                    ReleasePhase::Reserved | ReleasePhase::Staged(_) => return Err(State::Failed),
                    ReleasePhase::Publishing(identity) | ReleasePhase::Published(identity) => {
                        identity
                    }
                };
                if directory_identity(original).map_err(|_| State::Published)? != Some(identity)
                    || directory_identity(
                        &stop_stage_path(&self.workspace_parent, receipt.stage)
                            .map_err(|_| State::Published)?,
                    )
                    .map_err(|_| State::Published)?
                    .is_some()
                {
                    return Err(State::Published);
                }
                if matches!(receipt.phase, ReleasePhase::Publishing(_)) {
                    receipt = ledger
                        .advance_protected_release(receipt, ReleasePhase::Published(identity))
                        .map_err(|_| State::Published)?;
                }
                let credential = ledger
                    .reconcile_credential(assignment.operator, assignment.credential)
                    .map_err(|_| State::Published)?
                    .ok_or(State::Published)?;
                let scope = ProtectedRestoreScope {
                    mount: DocumentTarget {
                        session: SessionId([0; 16]),
                        resource: assignment.resource,
                        vault,
                    },
                    mount_execution: caller,
                    collection: assignment.collection,
                    credential,
                    review: receipt.review,
                };
                (
                    scope,
                    receipt.files,
                    receipt.bytes,
                    Some((receipt, identity)),
                )
            }
        };
        step.set("begin");
        let approval_deadline = authority.now().saturating_add(APPROVAL_MS);
        let deadline = approval_deadline.saturating_add(60 * 60 * 1000);
        let Ok((attempt, cancellation)) =
            authority.begin_stop_protected_folder(deadline, caller, scope)
        else {
            return Err(State::Failed);
        };
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .require_stop_protected_folder(attempt, caller, scope)
                    .is_ok()
        };
        let check = || {
            current()
                .then_some(())
                .ok_or_else(|| io::ErrorKind::Interrupted.into())
        };
        let mut unmounted = false;
        let result = (|| {
            step.set("enrollment");
            let enrollment = ledger
                .current(scope.credential)
                .map_err(|_| State::Failed)?;
            let request = enrollment
                .request(attempt.challenge)
                .map_err(|_| State::Failed)?;
            let recipient = enrollment.credential.recipient();
            step.set("user");
            let user = self
                .catalog
                .users
                .get(&caller.principal)
                .ok_or(State::Failed)?;
            let native_proof = || {
                let verify_for_ms =
                    remaining(approval_deadline, authority.now()).map_err(|_| State::Declined)?;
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
                check().map_err(|_| State::Declined)?;
                let relay = CancellationRelay::new(cancellation).map_err(|_| State::Failed)?;
                let (process, endpoint) = relay.launch_prompt(child).map_err(|_| State::Failed)?;
                let proof = endpoint
                    .exchange_document_change(
                        &prompt::document_change::Offer {
                            binding: prompt::Binding {
                                id: ticket,
                                session: attempt.session,
                                challenge: attempt.challenge,
                            },
                            scope: prompt::document_change::Scope {
                                vault: scope.collection.vault,
                                resource: scope.mount.resource,
                                profile: caller.profile,
                                action: prompt::document_change::Action::StopProtectingFolder {
                                    digest: scope.review,
                                    files,
                                    bytes,
                                },
                                user_label: user,
                                application_label: path,
                                document_label: "Protected folder",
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
            step.set("approval");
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
            check().map_err(|_| State::Declined)?;
            step.set("accept");
            let assertion = ledger
                .accept(attempt.challenge, proof)
                .map_err(|_| State::Failed)?;
            let present = || {
                (self.observe_presence)(
                    authority,
                    attempt.session,
                    recipient,
                    PresenceProfile::ConnectionMonitored,
                )
                .map_err(|_| State::Declined)
            };
            let presence = present()?;
            step.set("republish");
            if let Some((receipt, identity)) = previous {
                // ponytail: the assertion is consumed for the key below, so mark
                // the policy reload here. A later failure leaves the reload
                // pending, which blocks policy edits until a retry returns it.
                authority
                    .retire_stop_protected_folder(
                        attempt,
                        caller,
                        scope,
                        &assertion,
                        &presence,
                        || Ok::<_, io::Error>(()),
                    )
                    .map_err(|_| State::Declined)?;
                let envelope = ledger
                    .collection_envelope(scope.collection, recipient)
                    .map_err(|_| State::Published)?
                    .ok_or(State::Published)?;
                let key = assertion
                    .into_recipient_key()
                    .and_then(|key| {
                        key.unwrap_collection(scope.collection, &envelope)
                    })
                    .map_err(|_| State::Published)?;
                let (mut store, _storage) =
                    open_document_store(paths, &owner, scope.collection, None)
                        .map_err(|_| State::Published)?;
                let store = ProtectedStore {
                    store: &mut store,
                    key: &key,
                    route: &[],
                };
                let tree = store.review_stop_tree().map_err(|_| State::Published)?;
                if tree.digest(path) != receipt.review || tree.files != files || tree.bytes != bytes
                {
                    return Err(State::Published);
                }
                let stage = EncryptedStopStage::open_published(original.clone(), owner, identity)
                    .map_err(|_| State::Published)?;
                let key_current = || {
                    check()?;
                    present()
                        .map(|_| ())
                        .map_err(|_| io::ErrorKind::Interrupted.into())
                };
                let owner_sid = launch.user_sid();
                // After the handover the user may edit or delete these files,
                // so they no longer need to match the vault.
                if !stage
                    .owner_granted(&owner_sid)
                    .map_err(|_| State::Published)?
                {
                    stage
                        .make_plaintext(&store, tree, key_current)
                        .map_err(|_| State::Published)?;
                    stage
                        .grant_owner(&store, tree, &owner_sid, key_current)
                        .map_err(|_| State::Published)?;
                    stage
                        .check_owner_access(&store, tree, launch, key_current)
                        .map_err(|_| State::Published)?;
                }
                key_current().map_err(|_| State::Published)?;
                retire_published_folder(ticket, caller.principal, original, receipt, &ledger)
                    .map_err(|_| State::Published)?;
                return Ok(State::Returned);
            }
            let ReleaseSource::Mounted(review) = &source else {
                return Err(State::Failed);
            };
            step.set("hold");
            let hold = review.hold().map_err(|_| State::Failed)?;
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| State::Failed)?;
            step.set("reserve");
            let stage_path =
                stop_stage_path(&self.workspace_parent, nonce).map_err(|_| State::Failed)?;
            let mut receipt = ReleaseReceipt {
                scope: scope.collection,
                stage: nonce,
                path_digest,
                review: scope.review,
                files,
                bytes,
                phase: ReleasePhase::Reserved,
            };
            let presence = present()?;
            authority
                .deliver_stop_protected_folder(
                    attempt,
                    caller,
                    scope,
                    &assertion,
                    &presence,
                    || ledger.reserve_protected_release(receipt),
                )
                .map_err(|_| State::Failed)?;
            step.set("staging");
            let mut staging = None;
            let mut published = false;
            let result = (|| {
                check().map_err(|_| State::Declined)?;
                let stage = staging.insert(
                    EncryptedStopStage::create(stage_path.clone(), owner.clone())
                        .map_err(|_| State::Failed)?,
                );
                step.set("stage-identity");
                let identity = stage.identity().map_err(|_| State::Failed)?;
                receipt = ledger
                    .advance_protected_release(receipt, ReleasePhase::Staged(identity))
                    .map_err(|_| State::Failed)?;
                step.set("stage-tree");
                review
                    .with_store(&hold, |store| stage.stage_tree(&store, review.tree, check))
                    .map_err(|_| {
                        if current() {
                            State::Failed
                        } else {
                            State::Declined
                        }
                    })?;
                check().map_err(|_| State::Declined)?;
                step.set("unmount");
                let (complete, wait) = mpsc::sync_channel(1);
                unmount
                    .try_send(Unmount {
                        review: Arc::clone(review),
                        complete,
                    })
                    .map_err(|_| State::Failed)?;
                loop {
                    match wait.recv_timeout(Duration::from_millis(25)) {
                        Ok(true) => {
                            unmounted = true;
                            break;
                        }
                        Ok(false) => {
                            step.set("unmount-refused");
                            return Err(State::Failed);
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            step.set("unmount-dropped");
                            return Err(State::Failed);
                        }
                        Err(RecvTimeoutError::Timeout) => check().map_err(|_| State::Declined)?,
                    }
                }
                step.set("path-check");
                if launch
                    .with_operator(|| directory_identity(&review.path))
                    .map_err(|_| State::Failed)?
                    .map_err(|_| State::Failed)?
                    .is_some()
                {
                    return Err(State::Failed);
                }
                let presence = present()?;
                step.set("publish-ledger");
                receipt = ledger
                    .advance_protected_release(receipt, ReleasePhase::Publishing(identity))
                    .map_err(|_| State::Failed)?;
                step.set("publish-authority");
                authority
                    .deliver_stop_protected_folder(
                        attempt,
                        caller,
                        scope,
                        &assertion,
                        &presence,
                        || {
                            step.set("publish-rename");
                            // The service account cannot add entries to the
                            // user's folder; rename as the approving operator,
                            // who bound the destination.
                            launch
                                .with_operator(|| stage.publish(&destination, &review.path))
                                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))
                                .flatten()
                                .inspect_err(|error| {
                                    os_error.set(error.raw_os_error().map(|code| code as u32));
                                })
                        },
                    )
                    .map_err(|_| State::Failed)?;
                step.set("published");
                published = true;
                receipt = ledger
                    .advance_protected_release(receipt, ReleasePhase::Published(identity))
                    .map_err(|_| State::Published)?;
                review
                    .with_store(&hold, |store| {
                        stage.make_plaintext(&store, review.tree, check)
                    })
                    .map_err(|_| State::Published)?;
                step.set("grant-owner");
                let recipient_sid = launch.user_sid();
                review
                    .with_store(&hold, |store| {
                        stage.grant_owner(&store, review.tree, &recipient_sid, check)
                    })
                    .map_err(|_| State::Published)?;
                review
                    .with_store(&hold, |store| {
                        stage.check_owner_access(&store, review.tree, launch, check)
                    })
                    .map_err(|_| State::Published)?;
                step.set("retire");
                let presence = present().map_err(|_| State::Published)?;
                authority
                    .retire_stop_protected_folder(
                        attempt,
                        caller,
                        scope,
                        &assertion,
                        &presence,
                        || {
                            retire_published_folder(
                                ticket,
                                caller.principal,
                                &review.path,
                                receipt,
                                &ledger,
                            )
                        },
                    )
                    .map_err(|_| State::Published)?;
                Ok(State::Returned)
            })();
            if !published {
                let discarded = match staging.take() {
                    Some(mut stage) => stage.discard(),
                    None => EncryptedStopStage::recover_reserved(stage_path.clone(), owner),
                };
                if discarded.is_err()
                    || directory_identity(&stage_path).ok() != Some(None)
                    || clear_private_receipt(&ledger, receipt).is_err()
                {
                    step.set("discard");
                    return Err(State::Failed);
                }
            }
            result
        })();
        if unmounted {
            let _ = authority.revoke(scope.mount.session, RevokeReason::WorkspaceUnavailable);
        }
        let _ = authority.cancel_stop_protected_folder(attempt, scope);
        result
    }
}

fn clear_private_receipt(
    ledger: &Ledger,
    receipt: ReleaseReceipt,
) -> Result<(), crate::auth::ledger::Error> {
    let existing = ledger.protected_release(receipt.scope)?;
    if let Some(existing) = existing.filter(|existing| existing.stage == receipt.stage) {
        ledger.clear_abandoned_release(existing)?;
    }
    Ok(())
}
