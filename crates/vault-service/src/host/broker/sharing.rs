//! Trusted Windows orchestration for the two local sharing approvals.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId,
    broker::share::Invitation,
    prompt::{Binding, share},
};

use crate::{
    auth::{
        ledger::{self, CurrentEnrollment},
        verify::VerifiedAssertion,
    },
    coordinator::{ApprovalCancellation, Coordinator, ShareChange},
    host::interactive::InteractiveSession,
    ipc::windows::LaunchIdentity,
};

use super::{APPROVAL_MS, catalog::Catalog, enrollment::PromptLaunch};

pub(super) mod manager;

struct LocalShare<'a> {
    catalog: &'a Catalog,
    prompt: PromptLaunch<'a>,
}

#[derive(Debug)]
pub(super) enum Error {
    Failed,
    Unconfirmed,
}

impl From<ledger::Error> for Error {
    fn from(error: ledger::Error) -> Self {
        match error {
            ledger::Error::DurabilityUnknown(_) => Self::Unconfirmed,
            _ => Self::Failed,
        }
    }
}

pub(super) fn run_local(
    catalog: &Catalog,
    prompt: PromptLaunch<'_>,
    authority: &Coordinator,
    owner: (&LaunchIdentity, InteractiveSession),
    recipient: (&LaunchIdentity, InteractiveSession),
    invitation: Invitation,
    cancelled: &AtomicBool,
) -> Result<bool, Error> {
    LocalShare { catalog, prompt }.run(authority, owner, recipient, invitation, cancelled)
}

pub(super) fn change(
    catalog: &Catalog,
    prompt: PromptLaunch<'_>,
    authority: &Coordinator,
    owner: (&LaunchIdentity, InteractiveSession),
    invitation: Invitation,
    change: ShareChange,
    cancelled: &AtomicBool,
) -> Result<bool, Error> {
    LocalShare { catalog, prompt }.change(authority, owner, invitation, change, cancelled)
}

impl LocalShare<'_> {
    /// Run off the SCM loop with separate identities captured at broker intake.
    /// Both interactive sessions must stay current through the final commit.
    fn run(
        &self,
        authority: &Coordinator,
        (owner, owner_session): (&LaunchIdentity, InteractiveSession),
        (recipient, recipient_session): (&LaunchIdentity, InteractiveSession),
        invitation: Invitation,
        cancelled: &AtomicBool,
    ) -> Result<bool, Error> {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Failed);
        }
        let sender = owner.execution();
        let receiver = recipient.execution();
        let Invitation {
            vault,
            resource,
            mode,
            ..
        } = invitation;
        owner_session.require_current().map_err(|_| Error::Failed)?;
        recipient_session
            .require_current()
            .map_err(|_| Error::Failed)?;
        let mut sources = self
            .catalog
            .resolve_local_share(invitation, sender.principal, false)
            .map_err(|_| Error::Failed)?;
        let expiry = authority.now().saturating_add(APPROVAL_MS);
        let deadline = Instant::now() + Duration::from_millis(APPROVAL_MS);
        let (attempt, owner_cancel) = authority
            .begin_share(expiry, sender, receiver, sources.scope)
            .map_err(|_| Error::Failed)?;
        let result = (|| {
            let recipient_cancel = authority
                .observe_share_recipient(attempt, sender, receiver)
                .map_err(|_| Error::Failed)?;
            let current = || {
                !cancelled.load(Ordering::Acquire)
                    && authority.require_share(attempt, sender, receiver).is_ok()
                    && owner_session.require_current().is_ok()
                    && recipient_session.require_current().is_ok()
            };
            let scope = |role| {
                let (actor_label, other_label) = match role {
                    share::Role::Owner
                    | share::Role::Remove
                    | share::Role::RemoveHosted
                    | share::Role::ReinstateHosted => {
                        (sources.owner_label, sources.recipient_label)
                    }
                    share::Role::Recipient => (sources.recipient_label, sources.owner_label),
                };
                share::Scope {
                    vault,
                    resource,
                    role,
                    mode,
                    verify_for_ms: 0,
                    actor_label,
                    other_label,
                    vault_label: sources.vault_label,
                    resource_label: sources.resource_name.as_str(),
                }
            };
            let id = attempt.session();
            let binding = |challenge| Binding {
                id: RequestId(id.0),
                session: id,
                challenge,
            };
            let Some(owner_evidence) = self.capture(
                owner,
                &sources.owner,
                (
                    binding(attempt.owner_challenge()),
                    scope(share::Role::Owner),
                ),
                owner_cancel,
                deadline,
                current,
            )?
            else {
                return Ok(false);
            };
            let Some(recipient_evidence) = self.capture(
                recipient,
                &sources.recipient,
                (
                    binding(attempt.recipient_challenge()),
                    scope(share::Role::Recipient),
                ),
                recipient_cancel,
                deadline,
                current,
            )?
            else {
                return Ok(false);
            };
            if !current() {
                return Err(Error::Failed);
            }
            let owner_proof = sources
                .ledger
                .accept(attempt.owner_challenge(), owner_evidence)?;
            let recipient_proof = sources
                .ledger
                .accept(attempt.recipient_challenge(), recipient_evidence)?;
            if !current() {
                return Err(Error::Failed);
            }
            sources.ledger.share_authorized(
                authority,
                attempt,
                sender,
                receiver,
                owner_proof,
                recipient_proof,
            )?;
            Ok(true)
        })();
        let cancellation = authority.cancel_share(attempt).map_err(|_| Error::Failed);
        if matches!(result, Ok(false)) {
            cancellation?;
        }
        result
    }

    fn change(
        &self,
        authority: &Coordinator,
        (caller, session): (&LaunchIdentity, InteractiveSession),
        invitation: Invitation,
        change: ShareChange,
        cancelled: &AtomicBool,
    ) -> Result<bool, Error> {
        let execution = caller.execution();
        if cancelled.load(Ordering::Acquire) || session.require_current().is_err() {
            return Err(Error::Failed);
        }
        let mut sources = if change.protected() {
            self.catalog
                .resolve_protected_share(invitation, execution.principal)
        } else if change.hosted() {
            self.catalog
                .resolve_hosted_removal(invitation, execution.principal)
        } else {
            self.catalog
                .resolve_local_share(invitation, execution.principal, true)
        }
        .map_err(|_| Error::Failed)?;
        let deadline = Instant::now() + Duration::from_millis(APPROVAL_MS);
        let expires = authority.now().saturating_add(APPROVAL_MS);
        let (removal, cancellation) = authority
            .begin_share_change(expires, execution, sources.scope, change)
            .map_err(|_| Error::Failed)?;
        let result = (|| {
            let current = || {
                !cancelled.load(Ordering::Acquire)
                    && authority.require_share_removal(removal, execution).is_ok()
                    && session.require_current().is_ok()
            };
            let id = removal.session();
            let binding = Binding {
                id: RequestId(id.0),
                session: id,
                challenge: removal.challenge(),
            };
            let scope = share::Scope {
                vault: invitation.vault,
                resource: invitation.resource,
                mode: invitation.mode,
                role: match change {
                    ShareChange::RemoveLocal => share::Role::Remove,
                    ShareChange::RevokeHosted => share::Role::RemoveHosted,
                    ShareChange::ReinstateHosted => share::Role::ReinstateHosted,
                    ShareChange::OfferProtected => share::Role::Owner,
                    ShareChange::RevokeProtected => share::Role::Remove,
                },
                verify_for_ms: 0,
                actor_label: sources.owner_label,
                other_label: sources.recipient_label,
                vault_label: sources.vault_label,
                resource_label: sources.resource_name.as_str(),
            };
            let native_proof = || {
                self.capture(
                    caller,
                    &sources.owner,
                    (binding, scope),
                    cancellation,
                    deadline,
                    current,
                )
            };
            #[cfg(test)]
            let fixture = change
                .protected()
                .then(crate::host::installed::milestone_3_authenticator)
                .flatten();
            #[cfg(test)]
            let evidence = if let Some(fixture) = fixture {
                if !current() || Instant::now() >= deadline {
                    return Err(Error::Failed);
                }
                let request = sources
                    .owner
                    .request(binding.challenge)
                    .map_err(|_| Error::Failed)?;
                fixture
                    .lock()
                    .map_err(|_| Error::Failed)?
                    .verify_fixture_approval(authority, &sources.owner, binding.challenge, &request)
            } else {
                native_proof()?
            };
            #[cfg(not(test))]
            let evidence = native_proof()?;
            let Some(evidence) = evidence else {
                return Ok(false);
            };
            if !current() {
                return Err(Error::Failed);
            }
            let proof = sources.ledger.accept(removal.challenge(), evidence)?;
            if !current() {
                return Err(Error::Failed);
            }
            if change.protected() {
                let binding = sources.protected_binding.ok_or(Error::Failed)?;
                sources.ledger.change_protected_share_authorized(
                    authority, removal, execution, proof, binding,
                )?;
            } else if change.hosted() {
                sources
                    .ledger
                    .change_hosted_share_authorized(authority, removal, execution, proof)?;
            } else {
                sources
                    .ledger
                    .remove_share_authorized(authority, removal, execution, proof)?;
            }
            Ok(true)
        })();
        let cancellation = authority
            .cancel_share_removal(removal)
            .map_err(|_| Error::Failed);
        if matches!(result, Ok(false)) {
            cancellation?;
        }
        result
    }

    fn capture(
        &self,
        caller: &LaunchIdentity,
        enrollment: &CurrentEnrollment,
        (binding, mut scope): (Binding, share::Scope<'_>),
        cancellation: ApprovalCancellation,
        deadline: Instant,
        current: impl Fn() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        scope.verify_for_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if scope.verify_for_ms == 0 || !current() {
            return Err(Error::Failed);
        }
        let request = enrollment
            .request(binding.challenge)
            .map_err(|_| Error::Failed)?;
        let offer = share::Offer {
            binding,
            scope,
            rp_id: request.rp_id(),
            credential: request.credential_id(),
            prf_input: request.prf_input(),
        };
        let (_relay, child, pipe) = self
            .prompt
            .start(caller, cancellation)
            .map_err(|_| Error::Failed)?;
        let proof = pipe
            .exchange_share(&offer, enrollment, deadline, current)
            .map_err(|_| Error::Failed)?;
        child
            .wait_for_exit(
                Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
            )
            .map_err(|_| Error::Failed)?;
        Ok(proof)
    }
}
