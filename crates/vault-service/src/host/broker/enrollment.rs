//! Initial enrollment through an authenticated Windows management task.

use std::{
    io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use vault_core::{policy::PrincipalId, storage::envelope::RecipientIdentity};
use vault_protocol::{
    ProfileId, RequestId, VaultId,
    prompt::{
        Binding,
        enrollment::{Creation, Purpose},
    },
};

use crate::{
    auth::{
        ledger::{self, windows_key},
        prompt_cancel::CancellationRelay,
        registration::{ConfirmedEnrollment, VaultRegistration},
        windows::attestation::TrustedModel,
    },
    coordinator::{self, ApprovalCancellation, Coordinator, EnrollmentAttempt},
    host::interactive::InteractiveSession,
    ipc::windows::{LaunchIdentity, endpoint::prompt},
    isolation::windows::{self as isolation, RestrictedProcess, SuspendedProcess},
    sessions::RevokeReason,
    sharing::{SharedHostOpenError, SharedHostRoute},
};

use super::catalog::Catalog;
pub(in crate::host) mod manager;

#[derive(Clone, Copy)]
pub struct PromptLaunch<'a> {
    pub profile: ProfileId,
    pub executable: &'a Path,
    pub workspace_parent: &'a Path,
}

pub(in crate::host) struct RemoteEnrollment {
    pub(in crate::host) identity: RecipientIdentity,
    pub(in crate::host) host: Arc<SharedHostRoute>,
}

/// Inputs resolved from protected deployment policy.
pub struct InitialEnrollment<'a> {
    vault: VaultId,
    principal: PrincipalId,
    user_label: &'a str,
    registration: &'a VaultRegistration,
    prompt: PromptLaunch<'a>,
    ledger_directory: &'a Path,
    reserved_local_record: Option<[u8; 16]>,
    remote: Option<&'a RemoteEnrollment>,
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Interactive(RevokeReason),
    Ledger(ledger::Error),
    LedgerOpen(windows_key::Error),
    Relay(io::Error),
    Isolation(isolation::Error),
    Exchange(prompt::Error),
    SharedHost(SharedHostOpenError),
    SharedOffer(crate::sharing::SharedEnrollmentExchangeError),
    RemoteUnconfirmed,
    #[cfg(test)]
    Fixture(io::Error),
}

impl Error {
    fn shared_audit_reason(&self) -> Option<String> {
        use crate::sharing::ConnectError;

        let reason = match self {
            Self::SharedHost(SharedHostOpenError::WrongEnrollment) => "shared-enrollment-identity",
            Self::SharedHost(SharedHostOpenError::Host(ConnectError::WrongHost)) => {
                "shared-enrollment-host-pin"
            }
            Self::SharedHost(SharedHostOpenError::Host(_)) => "shared-enrollment-host-connection",
            Self::SharedHost(SharedHostOpenError::Credential(_)) => "shared-enrollment-vault",
            Self::SharedHost(SharedHostOpenError::Account(error)) => {
                return Some(format!(
                    "shared-enrollment-kerberos-{}",
                    error.audit_reason()
                ));
            }
            Self::SharedHost(SharedHostOpenError::Enrollment(_)) | Self::SharedOffer(_) => {
                "shared-enrollment-offer"
            }
            #[cfg(test)]
            Self::Fixture(_) => "shared-enrollment-software-fixture",
            _ => return None,
        };
        Some(reason.into())
    }
}

impl<'a> InitialEnrollment<'a> {
    /// Client requests identify the vault. The authenticated identity and
    /// protected catalog supply all enrollment trust and display settings.
    pub fn from_catalog(
        catalog: &'a Catalog,
        caller: &LaunchIdentity,
        vault: VaultId,
        prompt: PromptLaunch<'a>,
    ) -> Option<Self> {
        let principal = caller.execution().principal;
        let paths = catalog.vaults.get(&vault)?;
        Some(Self {
            vault,
            principal,
            user_label: catalog.users.get(&principal)?,
            registration: paths.registration.as_ref()?,
            prompt,
            ledger_directory: &paths.ledger_directory,
            reserved_local_record: catalog
                .local_enrollment_roots
                .get(&(principal, vault))
                .copied(),
            remote: catalog.shared_enrollments.get(&(principal, vault)),
        })
    }

    /// Run off the service control loop with an authenticated caller token.
    /// The coordinator admits only principals with explicit initial enrollment authority.
    pub fn run(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
    ) -> Result<Option<RecipientIdentity>, Error> {
        let execution = caller.execution();
        if execution.principal != self.principal {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let expires = authority
            .now()
            .saturating_add(vault_protocol::broker::enrollment::INITIAL_ENROLLMENT_MS);
        let (attempt, cancellation) = authority
            .begin_enrollment(expires, execution, self.vault)
            .map_err(Error::Authority)?;
        self.run_admitted(authority, caller, attempt, cancellation, expires)
    }

    fn run_admitted(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
        attempt: EnrollmentAttempt,
        cancellation: ApprovalCancellation,
        expires: u64,
    ) -> Result<Option<RecipientIdentity>, Error> {
        let result = caller
            .with_operator(|| InteractiveSession::observe(caller.execution().windows_session))
            .map_err(|_| Error::Interactive(RevokeReason::LifecycleUncertain))
            .and_then(|observation| observation.map_err(Error::Interactive))
            .and_then(|interactive| {
                self.exchange_and_commit(
                    authority,
                    caller,
                    attempt,
                    cancellation,
                    interactive,
                    expires,
                )
            });
        authority
            .cancel_enrollment(attempt)
            .map_err(Error::Authority)?;
        result
    }

    fn exchange_and_commit(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
        attempt: EnrollmentAttempt,
        cancellation: ApprovalCancellation,
        interactive: InteractiveSession,
        expires: u64,
    ) -> Result<Option<RecipientIdentity>, Error> {
        let execution = caller.execution();
        let current = || {
            authority.require_enrollment(attempt, execution).is_ok()
                && caller
                    .with_operator(|| interactive.require_current())
                    .is_ok_and(|current| current.is_ok())
        };
        let remaining = expires.saturating_sub(authority.now());
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let mut offer = Creation {
            binding: Binding {
                id: RequestId(attempt.session.0),
                session: attempt.session,
                challenge: attempt.challenge,
            },
            vault: self.vault,
            principal: execution.principal.0,
            purpose: Purpose::Initial,
            verify_for_ms: remaining as u32,
            user_label: self.user_label,
            vault_label: self.registration.label(),
            rp_id: self.registration.rp_id(),
        };
        if let Some(remote) = self.remote {
            if Instant::now() >= deadline || !current() {
                return Err(Error::Authority(coordinator::Error::Unavailable));
            }
            let mut ledger =
                windows_key::open(self.ledger_directory, self.vault).map_err(Error::LedgerOpen)?;
            ledger
                .require_vacant_shared_enrollment(self.vault, remote.identity.record_id)
                .map_err(Error::Ledger)?;
            let host_binding = remote.host.enrollment_binding();
            if let Some(fingerprint) = ledger
                .pending_remote_fingerprint(remote.identity, host_binding)
                .map_err(|_| Error::RemoteUnconfirmed)?
            {
                let receipt = remote
                    .host
                    .check_enrollment_status(caller, remote.identity, fingerprint, deadline)
                    .map_err(|_| Error::RemoteUnconfirmed)?;
                if let Some(enrolled) = ledger
                    .reconcile_remote_authorized(authority, attempt, execution, receipt, current)
                    .map_err(|_| Error::RemoteUnconfirmed)?
                {
                    return Ok(Some(enrolled));
                }
                if !current() || Instant::now() >= deadline {
                    return Err(Error::Authority(coordinator::Error::Unavailable));
                }
            }
            let host = remote
                .host
                .begin_initial_enrollment(
                    caller,
                    remote.identity,
                    self.registration.rp_id(),
                    deadline,
                )
                .map_err(Error::SharedHost)?;
            let remote_offer = host.offer().map_err(Error::SharedOffer)?;
            offer.binding.challenge = remote_offer.creation.binding.challenge;
            offer.verify_for_ms = offer.verify_for_ms.min(remote_offer.creation.verify_for_ms);
            offer.purpose = Purpose::SharedInitial {
                host_label: remote.host.display_host(),
            };
            if !current() || Instant::now() >= deadline {
                return Err(Error::Authority(coordinator::Error::Unavailable));
            }
            let model = TrustedModel {
                aaguid: self.registration.aaguid(),
                root_der: self.registration.root_der(),
                intermediates: self.registration.intermediates(),
            };
            #[cfg(test)]
            let fixture = crate::host::installed::milestone_3_authenticator();
            let native_enrollment = |host| {
                let (_relay, child, pipe) = self.prompt.start(caller, cancellation)?;
                let prepared = pipe
                    .exchange_shared_enrollment(&offer, &model, deadline, current, host)
                    .map_err(Error::Exchange)?;
                child
                    .wait_for_exit(
                        Duration::from_secs(1)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    )
                    .map_err(Error::Isolation)?;
                Ok(prepared)
            };
            #[cfg(test)]
            let prepared = if let Some(fixture) = fixture {
                Some(software_enrollment(
                    authority,
                    fixture,
                    &offer,
                    &model,
                    host,
                    || Instant::now() < deadline && current(),
                )?)
            } else {
                native_enrollment(host)?
            };
            #[cfg(not(test))]
            let prepared = native_enrollment(host)?;
            let Some(prepared) = prepared else {
                return Ok(None);
            };
            ledger
                .stage_remote_authorized(
                    authority,
                    attempt,
                    execution,
                    prepared.credential(),
                    host_binding,
                    current,
                )
                .map_err(|error| match error {
                    ledger::Error::DurabilityUnknown(_) => Error::RemoteUnconfirmed,
                    error => Error::Ledger(error),
                })?;
            if !current() || Instant::now() >= deadline {
                return Err(Error::RemoteUnconfirmed);
            }
            let confirmed = prepared
                .request_commit()
                .map_err(|_| Error::RemoteUnconfirmed)?;
            return ledger
                .enroll_remote_authorized(
                    authority,
                    attempt,
                    execution,
                    confirmed,
                    host_binding,
                    current,
                )
                .map(|proof| Some(proof.recipient()))
                .map_err(|_| Error::RemoteUnconfirmed);
        }
        let Some(confirmation) = self.prompt.confirm(
            caller,
            cancellation,
            &offer,
            self.registration,
            self.reserved_local_record,
            deadline,
            current,
        )?
        else {
            return Ok(None);
        };
        if !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let mut ledger =
            windows_key::open(self.ledger_directory, self.vault).map_err(Error::LedgerOpen)?;
        ledger
            .enroll_authorized(authority, attempt, execution, confirmation, current)
            .map(|proof| Some(proof.recipient()))
            .map_err(Error::Ledger)
    }
}

#[cfg(test)]
fn software_enrollment(
    authority: &Coordinator,
    fixture: &std::sync::Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>,
    offer: &Creation<'_>,
    model: &TrustedModel<'_>,
    host: crate::sharing::SharedEnrollmentClient,
    current: impl Fn() -> bool,
) -> Result<crate::sharing::SharedEnrollmentPrepared, Error> {
    use crate::auth::{registration, windows::attestation};
    use vault_protocol::prompt::enrollment::Capture;

    let unavailable = || Error::Authority(coordinator::Error::Unavailable);
    let request = registration::Request::new(
        offer.rp_id,
        PrincipalId(offer.principal),
        offer.user_label,
        offer.binding.challenge,
    )
    .map_err(|error| Error::Exchange(prompt::Error::Registration(error)))?;
    let (leaf, leaf_key) =
        crate::host::installed::milestone_3_attestation().map_err(Error::Fixture)?;
    let identity = host.identity();
    let capture = {
        let fixture = fixture.lock().map_err(|_| unavailable())?;
        if !fixture.has_recipient(identity) || !current() {
            return Err(unavailable());
        }
        fixture
            .registration_capture(&request, model.aaguid, &leaf, &leaf_key)
            .ok_or_else(unavailable)?
    };
    let attested = attestation::verify_packed_attestation(&request, &capture, model)
        .map_err(|error| Error::Exchange(prompt::Error::Attestation(error)))?;
    if !current() {
        return Err(unavailable());
    }
    let host = host
        .attest(Capture {
            credential: &capture.credential_id,
            authenticator_data: &capture.authenticator_data,
            attestation_object: &capture.attestation_object,
        })
        .map_err(Error::SharedOffer)?;
    let pending = attested
        .begin_recipient_enrollment(identity, host.request())
        .map_err(|error| Error::Exchange(prompt::Error::Enrollment(error)))?;
    if !current() {
        return Err(unavailable());
    }
    let assertion = fixture
        .lock()
        .map_err(|_| unavailable())?
        .capture_fixture_assertion(authority, pending.request())
        .ok_or_else(unavailable)?;
    let signature = assertion
        .fixture_host_signature()
        .encode()
        .map_err(|error| Error::Exchange(prompt::Error::EnrollmentSignature(error)))?;
    let confirmed = pending
        .confirm(assertion)
        .map_err(|error| Error::Exchange(prompt::Error::Enrollment(error)))?;
    if !current() {
        return Err(unavailable());
    }
    host.prepare_local_commit(offer.binding.session, confirmed, signature)
        .map_err(Error::SharedOffer)
}

impl PromptLaunch<'_> {
    #[expect(
        clippy::too_many_arguments,
        reason = "each input binds a separate enrollment credential or authorization result"
    )]
    pub(super) fn confirm(
        self,
        caller: &LaunchIdentity,
        cancellation: ApprovalCancellation,
        offer: &Creation<'_>,
        registration: &VaultRegistration,
        reserved_record: Option<[u8; 16]>,
        deadline: Instant,
        current: impl Fn() -> bool,
    ) -> Result<Option<ConfirmedEnrollment>, Error> {
        if Instant::now() >= deadline || caller.execution().profile == self.profile || !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let (_relay, child, pipe) = self.start(caller, cancellation)?;
        let model = TrustedModel {
            aaguid: registration.aaguid(),
            root_der: registration.root_der(),
            intermediates: registration.intermediates(),
        };
        let confirmation = pipe
            .exchange_enrollment(offer, &model, reserved_record, deadline, current)
            .map_err(Error::Exchange)?;
        child
            .wait_for_exit(
                Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
            )
            .map_err(Error::Isolation)?;
        drop(child);
        Ok(confirmation)
    }

    pub(super) fn start(
        self,
        caller: &LaunchIdentity,
        cancellation: ApprovalCancellation,
    ) -> Result<(CancellationRelay, RestrictedProcess, prompt::Endpoint), Error> {
        if caller.execution().profile == self.profile {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let launch = caller
            .for_profile(self.profile)
            .map_err(|_| Error::Authority(coordinator::Error::Unavailable))?;
        let prompt =
            SuspendedProcess::start_approval(launch, self.executable, self.workspace_parent)
                .map_err(Error::Isolation)?;
        let relay = CancellationRelay::new(cancellation).map_err(Error::Relay)?;
        let (child, pipe) = relay.launch_prompt(prompt).map_err(Error::Isolation)?;
        Ok((relay, child, pipe))
    }
}
