//! Windows management flow for replacement of a lost hardware credential.

use std::time::{Duration, Instant};

use vault_core::storage::envelope::recovery::{PACKAGE_BYTES, PackageKey};
use vault_protocol::{
    RequestId, VaultId,
    prompt::{
        Binding,
        enrollment::{Creation, Purpose},
    },
    windows::{MIN_SECURITY_KEY_API_VERSION, security_key_api_version},
};

use crate::{
    auth::{
        ledger::{
            self,
            recovery::{RecoverySource, RecoveryStore, Replacement},
        },
        recovery_media,
    },
    coordinator::{self, ApprovalCancellation, Coordinator, RecoveryAttempt},
    host::interactive::InteractiveSession,
    ipc::windows::LaunchIdentity,
    sessions::RevokeReason,
};

use super::{
    APPROVAL_MS,
    catalog::{Catalog, RecoverySourceError},
    enrollment::{self, PromptLaunch},
};

/// Supplied by trusted management after the operator confirms revocation and
/// the separate custody and the approved media location are established.
pub struct Request<'a> {
    pub vault: VaultId,
    pub lost: [u8; 16],
    pub media_path: &'a str,
    pub unlock_key: &'a PackageKey,
}

pub struct Recovery<'a> {
    pub catalog: &'a Catalog,
    pub prompt: PromptLaunch<'a>,
}

pub(super) enum Material<'a> {
    ApprovedFile {
        path: &'a str,
        key: &'a PackageKey,
    },
    Submitted {
        package: [u8; PACKAGE_BYTES],
        key: PackageKey,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    Declined,
    Replaced,
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Interactive(RevokeReason),
    Sources(RecoverySourceError),
    Media(recovery_media::Error),
    Ledger(ledger::Error),
    UnsupportedKeyApi,
    AfterLock(ReplacementError),
}

#[derive(Debug)]
pub enum ReplacementError {
    Interactive(RevokeReason),
    Prompt(enrollment::Error),
    Ledger(ledger::Error),
}

impl Recovery<'_> {
    /// Run off the SCM control loop with the verified operator's launch token.
    /// Once the credential lock commits, decline or cancellation leaves it in effect.
    pub fn run(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
        request: Request<'_>,
    ) -> Result<Outcome, Error> {
        let execution = caller.execution();
        if execution.profile == self.prompt.profile {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let expires = authority.now().saturating_add(APPROVAL_MS);
        let (attempt, cancellation) = authority
            .begin_recovery(expires, execution, request.vault, request.lost)
            .map_err(Error::Authority)?;
        let result = self.run_admitted(
            authority,
            caller,
            Material::ApprovedFile {
                path: request.media_path,
                key: request.unlock_key,
            },
            attempt,
            cancellation,
            expires,
        );
        authority
            .cancel_recovery(attempt)
            .map_err(Error::Authority)?;
        result
    }

    pub(super) fn run_admitted(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
        material: Material<'_>,
        attempt: RecoveryAttempt,
        cancellation: ApprovalCancellation,
        expires: u64,
    ) -> Result<Outcome, Error> {
        let execution = caller.execution();
        // The service account cannot necessarily query the owner's WTS session.
        // Retain the authenticated caller for the initial and subsequent checks.
        let interactive =
            InteractiveSession::observe_operator(caller).map_err(Error::Interactive)?;
        #[cfg(test)]
        let fixture = crate::host::installed::replacement_fixture();
        #[cfg(test)]
        let native_prompt = fixture.is_none();
        #[cfg(not(test))]
        let native_prompt = true;
        if native_prompt && security_key_api_version() < MIN_SECURITY_KEY_API_VERSION {
            return Err(Error::UnsupportedKeyApi);
        }
        let mut sources = self
            .catalog
            .resolve_recovery(authority, attempt, execution)
            .map_err(Error::Sources)?;
        let package = match material {
            Material::ApprovedFile { path, key } => {
                recovery_media::read_package(path, key, sources.recipient)
            }
            Material::Submitted { package, key } => key
                .unlock(sources.recipient, &package)
                .map_err(recovery_media::Error::Envelope),
        }
        .map_err(Error::Media)?;
        let collections: Vec<_> = sources
            .stores
            .iter()
            .map(|(collection, store)| {
                RecoverySource::Local(RecoveryStore {
                    collection: *collection,
                    store,
                })
            })
            .chain(
                sources
                    .servers
                    .iter()
                    .copied()
                    .map(RecoverySource::Postgres),
            )
            .chain(
                sources
                    .sql_servers
                    .iter()
                    .copied()
                    .map(RecoverySource::SqlServer),
            )
            .collect();
        let scope = Replacement {
            lost: attempt.lost(),
            operator: execution.principal,
            expected_recovery: sources.recipient,
            collections: &collections,
            challenge: attempt.challenge(),
        };
        interactive.require_current().map_err(Error::Interactive)?;
        sources
            .ledger
            .lock_for_recovery(authority, attempt, execution, &scope, &package)
            .map_err(Error::Ledger)?;

        let current = || {
            authority.require_recovery(attempt, execution).is_ok()
                && interactive.require_current().is_ok()
        };
        let remaining = expires.saturating_sub(authority.now());
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let offer = Creation {
            binding: Binding {
                id: RequestId(attempt.session().0),
                session: attempt.session(),
                challenge: attempt.challenge(),
            },
            vault: attempt.vault(),
            principal: sources.affected.0,
            purpose: Purpose::Replacement,
            verify_for_ms: remaining as u32,
            user_label: sources.affected_label,
            vault_label: sources.registration.label(),
            rp_id: sources.registration.rp_id(),
        };
        #[cfg(test)]
        if let Some(device) = fixture {
            // The same package, authorization, transaction and fresh unlock are
            // required. Only the disposable authenticator supplies the new proof.
            let mut device = device.lock().map_err(|_| Error::UnsupportedKeyApi)?;
            let (replacement, proof) = device
                .prepare_replacement(&sources.ledger.folder_first_fixture_seed(), &offer)
                .ok_or(Error::UnsupportedKeyApi)?;
            if !current() || Instant::now() >= deadline {
                return Ok(Outcome::Declined);
            }
            sources
                .ledger
                .replace_authorized(authority, attempt, execution, scope, &package, proof)
                .map_err(|error| Error::AfterLock(ReplacementError::Ledger(error)))?;
            *device = replacement;
            return Ok(Outcome::Replaced);
        }
        let Some(confirmation) = self
            .prompt
            .confirm(
                caller,
                cancellation,
                &offer,
                sources.registration,
                None,
                deadline,
                current,
            )
            .map_err(|error| Error::AfterLock(ReplacementError::Prompt(error)))?
        else {
            return Ok(Outcome::Declined);
        };
        interactive
            .require_current()
            .map_err(|error| Error::AfterLock(ReplacementError::Interactive(error)))?;
        sources
            .ledger
            .replace_authorized(authority, attempt, execution, scope, &package, confirmation)
            .map_err(|error| Error::AfterLock(ReplacementError::Ledger(error)))?;
        Ok(Outcome::Replaced)
    }
}
