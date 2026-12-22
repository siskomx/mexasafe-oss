use super::*;
use crate::{coordinator::PublishError, host::installed::protected_policy::EditPlan};
use vault_protocol::{VersionId, broker::restore::State};

impl Provider {
    pub(in crate::host::broker) fn approve_policy_edit(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        interactive: InteractiveSession,
        mut plan: EditPlan,
        ticket: RequestId,
        deadline: u64,
    ) -> State {
        let caller = launch.execution();
        let scope = plan.scope;
        let Ok((attempt, cancellation)) =
            authority.begin_protected_policy_edit(deadline, caller, scope)
        else {
            return State::Failed;
        };
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .require_protected_policy_edit(attempt, caller, scope)
                    .is_ok()
        };
        let result = (|| {
            let user = self
                .catalog
                .users
                .get(&caller.principal)
                .ok_or(State::Failed)?;
            let enrollment = plan
                .ledger
                .current(scope.credential)
                .map_err(|_| State::Failed)?;
            let recipient = enrollment.credential.recipient();
            let request = enrollment
                .request(attempt.challenge)
                .map_err(|_| State::Failed)?;
            let native_proof = || {
                let verify_for_ms =
                    remaining(deadline, authority.now()).map_err(|_| State::Declined)?;
                let end = Instant::now() + Duration::from_millis(verify_for_ms.into());
                let launch = launch
                    .for_profile(self.prompt_profile)
                    .map_err(|_| State::Failed)?;
                let child = SuspendedProcess::start_approval(
                    launch,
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
                                id: ticket,
                                session: attempt.session,
                                challenge: attempt.challenge,
                            },
                            scope: prompt::document_change::Scope {
                                vault: scope.vault,
                                resource: scope.anchor,
                                profile: caller.profile,
                                action: prompt::document_change::Action::EditProtectedPolicy {
                                    change: scope.change,
                                    digest: scope.review,
                                },
                                user_label: user,
                                application_label: &plan.path,
                                document_label: plan
                                    .signer
                                    .as_deref()
                                    .unwrap_or("Protected folder"),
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
            let assertion = plan
                .ledger
                .accept(attempt.challenge, proof)
                .map_err(|_| State::Failed)?;
            let presence = (self.observe_presence)(
                authority,
                attempt.session,
                recipient,
                PresenceProfile::ConnectionMonitored,
            )
            .map_err(|_| State::Declined)?;
            if !current() {
                return Err(State::Declined);
            }
            authority
                .publish_protected_policy_edit(
                    attempt,
                    caller,
                    scope,
                    &assertion,
                    &presence,
                    || plan.publish(),
                )
                .map_err(|error| match error {
                    PublishError::Authority(_) => State::Declined,
                    PublishError::Storage(_) => State::Unconfirmed,
                })?;
            Ok(State::Committed(VersionId(ticket.0)))
        })();
        let _ = authority.cancel_protected_policy_edit(attempt, scope);
        result.unwrap_or_else(|state| state)
    }
}
