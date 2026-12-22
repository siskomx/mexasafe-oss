//! Prepare a scoped recipient session with local and host key proof.

use std::sync::Arc;

use vault_protocol::sharing::document;

use super::{
    ApprovalDeclined, ApprovalRequest, CancellationRelay, Coordinator, Duration, Instant, Name,
    Provider, RequestId, SuspendedProcess, prompt, remaining,
};
use crate::{
    auth::ledger::windows_key,
    ipc::windows::service_user_sid,
    sessions::RevokeReason,
    sharing::{
        EndpointPins, ExchangeError, PreparedLocalSharedView, PreparedSharedView, SharedHostRoute,
        WindowsBrokerSigningKey,
    },
    windows_security::pin_service_directory,
};

pub(in crate::host::broker) struct SharedViewError(
    #[cfg_attr(
        not(all(feature = "winfsp-pilot", mexasafe_native_workspace)),
        allow(dead_code)
    )]
    RevokeReason,
);

impl SharedViewError {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(in crate::host::broker) fn revoke_reason(self) -> RevokeReason {
        self.0
    }

    fn from_confirmation(error: ExchangeError) -> Self {
        if matches!(error, ExchangeError::ShareRevoked) {
            Self(RevokeReason::ShareAccessRevoked)
        } else {
            Self::from(ApprovalDeclined)
        }
    }
}

impl From<ApprovalDeclined> for SharedViewError {
    fn from(_: ApprovalDeclined) -> Self {
        Self(RevokeReason::VerificationFailed)
    }
}

impl Provider {
    /// Run on the approval worker with a protected route, signer and
    /// document display name. Each challenge has a separate key capture.
    pub(in crate::host::broker) fn prepare_shared_view(
        &self,
        authority: &Arc<Coordinator>,
        launch: &crate::ipc::windows::LaunchIdentity,
        request: ApprovalRequest,
        route: &SharedHostRoute,
        name: Name,
        broker: (&Arc<WindowsBrokerSigningKey>, Option<EndpointPins>),
    ) -> Result<PreparedSharedView, SharedViewError> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let identity = launch.execution();
        let [resource] = request.intent.resources.as_slice() else {
            return Err(ApprovalDeclined.into());
        };
        let scope = document::Open {
            vault: request.intent.vault,
            resource: *resource,
            profile: identity.profile,
            mode: request.intent.editor_mode().ok_or(ApprovalDeclined)?,
        };
        if identity != request.intent.execution
            || scope.vault != route.vault()
            || self.prompt_profile == identity.profile
            || authority
                .pending_handoff_review(request.attempt, request.deadline, &request.intent)
                .map_err(|_| ApprovalDeclined)?
                .is_some()
        {
            return Err(ApprovalDeclined.into());
        }
        let paths = self
            .catalog
            .vaults
            .get(&scope.vault)
            .ok_or(ApprovalDeclined)?;
        let owner = service_user_sid().map_err(|_| ApprovalDeclined)?;
        let _ledger_directory =
            pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| ApprovalDeclined)?;
        let mut ledger = windows_key::open(&paths.ledger_directory, scope.vault)
            .map_err(|_| ApprovalDeclined)?;
        let enrollment = ledger
            .current(request.intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        let recipient = enrollment.credential.recipient();
        if recipient.principal != identity.principal || recipient.vault != scope.vault {
            return Err(ApprovalDeclined.into());
        }
        let user_label = self
            .catalog
            .users
            .get(&identity.principal)
            .ok_or(ApprovalDeclined)?;
        let application_label = self
            .catalog
            .applications
            .get(&scope.profile)
            .ok_or(ApprovalDeclined)?;
        let ApprovalRequest {
            attempt,
            deadline,
            intent,
            cancellation,
            interactive,
            workspace_name: request_workspace_name,
            ..
        } = request;
        let approval_deadline = deadline.min(intent.expires_at);
        let deadline = Instant::now()
            + Duration::from_millis(u64::from(remaining(approval_deadline, authority.now())?));
        let current = || {
            Instant::now() < deadline
                && interactive.require_current().is_ok()
                && authority
                    .validate_worker_attachment(attempt.session, identity)
                    .is_ok()
        };
        let relay = CancellationRelay::new(cancellation).map_err(|_| ApprovalDeclined)?;
        let launch_prompt = || {
            if !current() {
                return Err(ApprovalDeclined);
            }
            let prompt_login = launch
                .for_profile(self.prompt_profile)
                .map_err(|_| ApprovalDeclined)?;
            let child = SuspendedProcess::start_approval(
                prompt_login,
                &self.executable,
                &self.workspace_parent,
            )
            .map_err(|_| ApprovalDeclined)?;
            relay.launch_prompt(child).map_err(|_| ApprovalDeclined)
        };
        let assertion_request = enrollment
            .request(attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;
        let offer = |stage, challenge| {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| ApprovalDeclined)?;
            let now = authority.now();
            let document = prompt::Offer {
                binding: prompt::Binding {
                    id: RequestId(id),
                    session: attempt.session,
                    challenge,
                },
                scope: prompt::Scope {
                    vault: scope.vault,
                    resource: scope.resource,
                    profile: scope.profile,
                    mode: scope.mode,
                    user_label,
                    application_label,
                    resource_label: name.as_str(),
                    workspace_name: request_workspace_name.as_deref(),
                    verify_for_ms: remaining(approval_deadline, now)?,
                    access_for_ms: remaining(intent.expires_at, now)?,
                },
                rp_id: assertion_request.rp_id(),
                credential: assertion_request.credential_id(),
                prf_input: assertion_request.prf_input(),
            };
            Ok::<_, ApprovalDeclined>(prompt::SharedViewOffer {
                document,
                host_label: route.display_host(),
                stage,
            })
        };
        let capture_local = || {
            let (local_prompt, endpoint) = launch_prompt()?;
            let local = endpoint
                .exchange_shared_view_local(
                    &offer(prompt::SharedViewStage::Local, attempt.challenge)?,
                    &enrollment,
                    deadline,
                    current,
                )
                .map_err(|_| ApprovalDeclined)?
                .ok_or(ApprovalDeclined)?;
            local_prompt
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            Ok::<_, ApprovalDeclined>(local)
        };
        #[cfg(test)]
        let fixture = matches!(broker.1, Some(EndpointPins::ProtectedFolder(_)))
            .then(crate::host::installed::milestone_3_authenticator)
            .flatten();
        #[cfg(test)]
        let local = if let Some(fixture) = fixture {
            if !current() {
                return Err(ApprovalDeclined.into());
            }
            fixture
                .lock()
                .map_err(|_| ApprovalDeclined)?
                .verify_fixture_approval(
                    authority,
                    &enrollment,
                    attempt.challenge,
                    &assertion_request,
                )
                .ok_or(ApprovalDeclined)?
        } else {
            capture_local()?
        };
        #[cfg(not(test))]
        let local = capture_local()?;
        if !current() {
            return Err(ApprovalDeclined.into());
        }
        let remote = route
            .begin_broker_recipient(launch, &enrollment)
            .map_err(|_| ApprovalDeclined)?;
        if remote.challenge().challenge == attempt.challenge {
            return Err(ApprovalDeclined.into());
        }
        let remote_offer = offer(prompt::SharedViewStage::Host, remote.challenge().challenge)?;
        let capture_remote = |remote| {
            let (remote_prompt, endpoint) = launch_prompt()?;
            let connection = endpoint
                .exchange_shared_recipient(&remote_offer, &enrollment, remote, deadline, current)
                .map_err(|_| ApprovalDeclined)?
                .ok_or(ApprovalDeclined)?;
            drop(remote_prompt);
            Ok::<_, ApprovalDeclined>(connection)
        };
        #[cfg(test)]
        let connection = if fixture.is_some() {
            crate::host::installed::exchange_fixture_host_assertion(
                authority,
                &enrollment,
                remote_offer.document.binding,
                remote,
                deadline,
                current,
            )
            .ok_or(ApprovalDeclined)?
        } else {
            capture_remote(remote)?
        };
        #[cfg(not(test))]
        let connection = capture_remote(remote)?;
        if !current() {
            return Err(ApprovalDeclined.into());
        }
        let presence = (self.observe_presence)(
            authority,
            attempt.session,
            recipient,
            intent.presence_profile,
        )?;
        let local = PreparedLocalSharedView::verify(
            authority,
            attempt,
            identity,
            scope,
            &mut ledger,
            local,
            presence,
        )
        .map_err(|_| ApprovalDeclined)?;
        let (signer, pins) = broker;
        let prepared = connection
            .open_windows_broker_shared_endpoint(
                authority,
                local,
                name,
                (signer.as_ref(), pins),
                current,
            )
            .map_err(SharedViewError::from_confirmation)?;
        let Some(pins) = pins else {
            return Ok(prepared);
        };
        let reader_authority = Arc::clone(authority);
        let observer = Arc::clone(&self.observe_presence);
        let signer = Arc::clone(signer);
        let profile = intent.presence_profile;
        prepared
            .with_endpoint_heartbeat(
                Arc::clone(authority),
                pins,
                move || {
                    interactive
                        .require_current()
                        .map_err(|_| ExchangeError::Closed)?;
                    observer(&reader_authority, attempt.session, recipient, profile)
                        .map_err(|_| ExchangeError::Closed)
                },
                move |message| signer.sign(message),
            )
            .map_err(|_| ApprovalDeclined.into())
    }
}

#[cfg(test)]
#[test]
fn shared_view_confirmation_preserves_only_confirmed_revocation() {
    assert_eq!(
        SharedViewError::from_confirmation(ExchangeError::ShareRevoked).0,
        RevokeReason::ShareAccessRevoked
    );
    for error in [
        ExchangeError::Closed,
        ExchangeError::InvalidBrokerProof,
        ExchangeError::Io(std::io::ErrorKind::ConnectionReset.into()),
    ] {
        assert_eq!(
            SharedViewError::from_confirmation(error).0,
            RevokeReason::VerificationFailed
        );
    }
}
