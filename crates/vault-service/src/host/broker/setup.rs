//! Trusted Windows orchestration for configured collection setup.

mod database;
mod folder;
pub(super) use database::DatabaseSetup;
pub(crate) use folder::FolderMigration;

use std::{
    io::{self, Read},
    time::{Duration, Instant},
};

use vault_core::storage::envelope::{
    self,
    recovery::{PACKAGE_BYTES, PackageKey, UnlockedPackage},
};
use vault_protocol::{
    RequestId, VaultId,
    prompt::{Binding, import},
};

use crate::{
    auth::{InputError, ledger, verify::VerifiedAssertion},
    coordinator::{self, ApprovalCancellation, Coordinator},
    documents::{
        SavedVersion,
        provision::{self, SetupAuthorization},
    },
    host::interactive::InteractiveSession,
    ipc::windows::{ImportSourceError as NativeSourceError, LaunchIdentity, endpoint::prompt},
    isolation::windows,
    sessions::RevokeReason,
};

use super::{
    APPROVAL_MS,
    catalog::{Catalog, ImportSourceError, ImportSources},
    enrollment::{self, PromptLaunch},
};

pub struct FirstImport<'a> {
    pub catalog: &'a Catalog,
    pub prompt: PromptLaunch<'a>,
    #[cfg(test)]
    pub(in crate::host::broker) software_authenticator:
        Option<&'a std::sync::Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>>,
}

pub(super) struct PendingSetup<'a> {
    pub authorization: SetupAuthorization<'a>,
    pub cancellation: ApprovalCancellation,
    pub expires: u64,
}

pub(super) struct SubmittedImport {
    pub path: String,
    pub encrypted_package: [u8; PACKAGE_BYTES],
    pub key: PackageKey,
    pub reviewed_inventory: Option<[u8; 32]>,
}

struct SetupSource<'a, R> {
    source: R,
    authorization: SetupAuthorization<'a>,
}

impl<R: Read> Read for SetupSource<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = self.authorization;
        authority
            .require_setup(attempt, execution)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        self.source.read(buffer)
    }
}

#[derive(Debug)]
pub enum Error {
    Binding,
    FolderSourceChanged,
    Authority(coordinator::Error),
    Interactive(RevokeReason),
    Source(ImportSourceError),
    NativeSource(NativeSourceError),
    Package(envelope::Error),
    Request(InputError),
    Launch(enrollment::Error),
    Exchange(prompt::Error),
    PromptExit(windows::Error),
    Ledger(ledger::Error),
    Import(provision::Error),
    Migration(crate::documents::migration::StageError<NativeSourceError>),
    DedicatedRoot(crate::documents::migration::StageError<()>),
}

impl FirstImport<'_> {
    /// Run off the SCM loop after trusted intake has opened the source and
    /// verified the separately held recovery package. Only the configured
    /// source inventory can become visible in the collection.
    pub fn run(
        &self,
        authority: &Coordinator,
        caller: &LaunchIdentity,
        vault: VaultId,
        collection: [u8; 16],
        package: &UnlockedPackage,
        source: impl Read,
    ) -> Result<Option<SavedVersion>, Error> {
        let execution = caller.execution();
        let configured = self
            .catalog
            .first_import(execution.principal, vault, collection)
            .ok_or(Error::Binding)?;
        if package.recipient_key().identity() != configured.recovery {
            return Err(Error::Binding);
        }
        let expires = authority.now().saturating_add(APPROVAL_MS);
        let (attempt, cancellation) = authority
            .begin_setup(expires, execution, configured.scope())
            .map_err(Error::Authority)?;
        let authorization = SetupAuthorization {
            authority,
            attempt,
            execution,
        };
        let result = self.run_admitted(
            caller,
            PendingSetup {
                authorization,
                cancellation,
                expires,
            },
            package,
            source,
        );
        authority.cancel_setup(attempt).map_err(Error::Authority)?;
        result
    }

    pub(super) fn run_submitted(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        submitted: SubmittedImport,
    ) -> Result<Option<SavedVersion>, Error> {
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = pending.authorization;
        authority
            .require_setup(attempt, execution)
            .map_err(Error::Authority)?;
        let collection = attempt.scope().collection;
        let configured = self
            .catalog
            .first_import(execution.principal, collection.vault, collection.collection)
            .filter(|configured| configured.scope() == attempt.scope())
            .ok_or(Error::Binding)?;
        let package = submitted
            .key
            .unlock(configured.recovery, &submitted.encrypted_package)
            .map_err(Error::Package)?;
        drop(submitted.key);
        let source = caller
            .open_import_source(&submitted.path, configured.length)
            .map_err(Error::NativeSource)?;
        self.run_admitted(caller, pending, &package, source)
    }

    pub(super) fn run_dedicated_root(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        submitted: SubmittedImport,
    ) -> Result<Option<vault_core::storage::sqlite::Head>, Error> {
        let PendingSetup {
            authorization,
            cancellation,
            expires,
        } = pending;
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = authorization;
        if caller.execution() != execution || !submitted.path.is_empty() {
            return Err(Error::Binding);
        }
        let interactive =
            InteractiveSession::observe_operator(caller).map_err(Error::Interactive)?;
        let mut inputs = self
            .catalog
            .resolve_dedicated_root(authority, attempt, execution)
            .map_err(Error::Source)?;
        if inputs
            .ledger
            .first_import_status(inputs.configured.scope(), execution.principal)
            .map_err(Error::Ledger)?
            != ledger::CollectionImportStatus::NoSetupRecord
        {
            return Err(Error::Binding);
        }
        let package = submitted
            .key
            .unlock(inputs.configured.recovery, &submitted.encrypted_package)
            .map_err(Error::Package)?;
        drop(submitted.key);
        let current = || {
            authority.require_setup(attempt, execution).is_ok()
                && interactive.require_current().is_ok()
        };
        let Some(verified) = self.capture(
            caller,
            authorization,
            &inputs,
            cancellation,
            expires,
            true,
            current,
        )?
        else {
            return Ok(None);
        };
        interactive.require_current().map_err(Error::Interactive)?;
        authority
            .require_setup(attempt, execution)
            .map_err(Error::Authority)?;
        let assertion = inputs
            .ledger
            .accept(attempt.challenge(), verified)
            .map_err(Error::Ledger)?;
        provision::initialize_empty_root(
            &mut inputs.ledger,
            &mut inputs.store,
            assertion,
            &package,
            inputs.configured,
            authorization,
            (&crate::documents::migration::available_space, 0),
        )
        .map(Some)
        .map_err(Error::DedicatedRoot)
    }

    fn run_admitted(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        package: &UnlockedPackage,
        source: impl Read,
    ) -> Result<Option<SavedVersion>, Error> {
        let PendingSetup {
            authorization,
            cancellation,
            expires,
        } = pending;
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = authorization;
        if caller.execution() != execution {
            return Err(Error::Binding);
        }
        let interactive =
            InteractiveSession::observe_operator(caller).map_err(Error::Interactive)?;
        let mut inputs = self
            .catalog
            .resolve_first_import(authority, attempt, execution)
            .map_err(Error::Source)?;
        let current = || {
            authority.require_setup(attempt, execution).is_ok()
                && interactive.require_current().is_ok()
        };
        let Some(verified) = self.capture(
            caller,
            authorization,
            &inputs,
            cancellation,
            expires,
            false,
            current,
        )?
        else {
            return Ok(None);
        };
        interactive.require_current().map_err(Error::Interactive)?;
        authority
            .require_setup(attempt, execution)
            .map_err(Error::Authority)?;
        let assertion = inputs
            .ledger
            .accept(attempt.challenge(), verified)
            .map_err(Error::Ledger)?;
        provision::import_authorized(
            &mut inputs.ledger,
            &mut inputs.store,
            assertion,
            package,
            inputs.configured.document(),
            SetupSource {
                source,
                authorization,
            },
            authorization,
        )
        .map(Some)
        .map_err(Error::Import)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capture binds separate inputs from the installer and setup authorization"
    )]
    fn capture(
        &self,
        caller: &LaunchIdentity,
        authorization: SetupAuthorization<'_>,
        inputs: &ImportSources<'_>,
        cancellation: ApprovalCancellation,
        expires: u64,
        dedicated: bool,
        current: impl Fn() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        let remaining = expires.saturating_sub(authorization.authority.now());
        if remaining == 0 || !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let attempt = authorization.attempt;
        let request = inputs
            .enrollment
            .request(attempt.challenge())
            .map_err(Error::Request)?;
        #[cfg(test)]
        if let Some(authenticator) = self.software_authenticator {
            return fixture_setup_approval(
                authenticator,
                authorization,
                &inputs.enrollment,
                &request,
            );
        }
        let document = inputs.configured.document();
        let offer = import::Offer {
            binding: Binding {
                id: RequestId(attempt.session().0),
                session: attempt.session(),
                challenge: attempt.challenge(),
            },
            scope: import::Scope {
                vault: document.collection.vault,
                collection: document.collection.collection,
                key_id: document.collection.key_id,
                resource: document.resource,
                length: if dedicated { 0 } else { document.length },
                verify_for_ms: remaining as u32,
                user_label: inputs.operator_label,
                vault_label: inputs.vault_label,
                document_label: if dedicated {
                    "Mexasafe folder"
                } else {
                    document.name
                },
            },
            rp_id: request.rp_id(),
            credential: request.credential_id(),
            prf_input: request.prf_input(),
        };
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let (_relay, child, pipe) = self
            .prompt
            .start(caller, cancellation)
            .map_err(Error::Launch)?;
        let proof = if dedicated {
            pipe.exchange_create_folder(&offer, &inputs.enrollment, deadline, current)
        } else {
            pipe.exchange_import(&offer, &inputs.enrollment, deadline, current)
        }
        .map_err(Error::Exchange)?;
        child
            .wait_for_exit(
                Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
            )
            .map_err(Error::PromptExit)?;
        Ok(proof)
    }
}

#[cfg(test)]
fn fixture_setup_approval(
    authenticator: &std::sync::Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>,
    authorization: SetupAuthorization<'_>,
    enrollment: &ledger::CurrentEnrollment,
    request: &crate::auth::AssertionRequest,
) -> Result<Option<VerifiedAssertion>, Error> {
    let mut authenticator = authenticator.lock().map_err(|_| Error::Binding)?;
    Ok(authenticator.verify_fixture_approval(
        authorization.authority,
        enrollment,
        authorization.attempt.challenge(),
        request,
    ))
}
