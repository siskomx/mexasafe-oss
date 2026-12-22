//! Capture hardware approval for a protected database initializer.

use vault_core::storage::object::VersionId;
use vault_protocol::broker::import::Kind;

use crate::{
    auth::{ledger::CurrentEnrollment, verify::VerifiedAssertion},
    databases::{
        server_setup::{self, Engine},
        sqlite,
    },
};

use super::{
    Binding, Catalog, Duration, Error, Instant, InteractiveSession, LaunchIdentity, PendingSetup,
    PromptLaunch, RequestId, SetupAuthorization, SubmittedImport, coordinator, import,
};

pub(in crate::host::broker) struct DatabaseSetup<'a> {
    pub catalog: &'a Catalog,
    pub prompt: PromptLaunch<'a>,
}

impl DatabaseSetup<'_> {
    pub(in crate::host::broker) fn run_submitted(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        submitted: SubmittedImport,
        kind: Kind,
    ) -> Result<Option<VersionId>, Error> {
        let authorization = pending.authorization;
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = authorization;
        if caller.execution() != execution || !submitted.path.is_empty() {
            return Err(Error::Binding);
        }
        let interactive = if kind == Kind::SqlServer {
            InteractiveSession::observe_operator(caller)
        } else {
            InteractiveSession::observe(execution.windows_session)
        }
        .map_err(Error::Interactive)?;
        let current = || {
            authority.require_setup(attempt, execution).is_ok()
                && interactive.require_current().is_ok()
        };
        let engine = match kind {
            Kind::Postgres => Some(Engine::Postgres),
            Kind::SqlServer => Some(Engine::SqlServer),
            _ => None,
        };
        if let Some(engine) = engine {
            let mut inputs = self
                .catalog
                .resolve_server_setup(authority, attempt, execution, engine)
                .map_err(Error::Source)?;
            let configured = inputs.configured;
            let collection = configured.collection;
            let package = submitted
                .key
                .unlock(configured.recovery, &submitted.encrypted_package)
                .map_err(Error::Package)?;
            drop(submitted.key);
            let scope = import::Scope {
                vault: collection.vault,
                collection: collection.collection,
                key_id: collection.key_id,
                resource: configured.resource,
                length: 0,
                verify_for_ms: 0,
                user_label: inputs.operator_label,
                vault_label: inputs.vault_label,
                document_label: inputs.database_label,
            };
            let Some(proof) =
                self.capture(caller, pending, &inputs.enrollment, scope, current, kind)?
            else {
                return Ok(None);
            };
            let assertion = inputs
                .ledger
                .accept(attempt.challenge(), proof)
                .map_err(Error::Ledger)?;
            if !current() {
                return Err(Error::Authority(coordinator::Error::Unavailable));
            }
            return server_setup::initialize(
                &mut inputs.ledger,
                assertion,
                &package,
                configured,
                authorization,
            )
            .map(Some)
            .map_err(Error::Import);
        }
        if kind != Kind::Sqlite {
            return Err(Error::Binding);
        }
        let mut inputs = self
            .catalog
            .resolve_database_setup(authority, attempt, execution)
            .map_err(Error::Source)?;
        let configured = inputs.configured;
        let collection = configured.collection;
        let label = self
            .catalog
            .vaults
            .get(&collection.vault)
            .and_then(|paths| paths.databases.get(&configured.resource))
            .map(|database| database.label.as_str())
            .ok_or(Error::Binding)?;
        let package = submitted
            .key
            .unlock(configured.recovery, &submitted.encrypted_package)
            .map_err(Error::Package)?;
        drop(submitted.key);
        let scope = import::Scope {
            vault: collection.vault,
            collection: collection.collection,
            key_id: collection.key_id,
            resource: configured.resource,
            length: 0,
            verify_for_ms: 0,
            user_label: inputs.operator_label,
            vault_label: inputs.vault_label,
            document_label: label,
        };
        let Some(proof) =
            self.capture(caller, pending, &inputs.enrollment, scope, current, kind)?
        else {
            return Ok(None);
        };
        let assertion = inputs
            .ledger
            .accept(attempt.challenge(), proof)
            .map_err(Error::Ledger)?;
        if !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        sqlite::provision::initialize(
            &mut inputs.ledger,
            &mut inputs.store,
            assertion,
            &package,
            configured,
            authorization,
        )
        .map(|saved| Some(saved.version))
        .map_err(Error::Import)
    }

    fn capture(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        enrollment: &CurrentEnrollment,
        mut scope: import::Scope<'_>,
        current: impl Fn() -> bool,
        kind: Kind,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        let PendingSetup {
            authorization,
            cancellation,
            expires,
        } = pending;
        let SetupAuthorization {
            authority, attempt, ..
        } = authorization;
        let remaining = expires.saturating_sub(authority.now());
        if remaining == 0 || !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        scope.verify_for_ms = remaining as u32;
        let request = enrollment
            .request(attempt.challenge())
            .map_err(Error::Request)?;
        #[cfg(test)]
        if kind == Kind::SqlServer
            && let Some(fixture) = crate::host::installed::milestone_3_authenticator()
        {
            let proof = fixture
                .lock()
                .map_err(|_| Error::Binding)?
                .verify_fixture_approval(authority, enrollment, attempt.challenge(), &request);
            if authority.now() >= expires || !current() {
                return Err(Error::Authority(coordinator::Error::Unavailable));
            }
            return Ok(proof);
        }
        let session = attempt.session();
        let offer = import::Offer {
            binding: Binding {
                id: RequestId(session.0),
                session,
                challenge: attempt.challenge(),
            },
            scope,
            rp_id: request.rp_id(),
            credential: request.credential_id(),
            prf_input: request.prf_input(),
        };
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let (_relay, child, pipe) = self
            .prompt
            .start(caller, cancellation)
            .map_err(Error::Launch)?;
        let proof = match kind {
            Kind::Postgres => pipe.exchange_postgres_setup(&offer, enrollment, deadline, &current),
            Kind::Sqlite => pipe.exchange_sqlite_setup(&offer, enrollment, deadline, &current),
            Kind::SqlServer => {
                pipe.exchange_sqlserver_setup(&offer, enrollment, deadline, &current)
            }
            _ => return Err(Error::Binding),
        }
        .map_err(Error::Exchange)?;
        child
            .wait_for_exit(
                Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
            )
            .map_err(Error::PromptExit)?;
        if !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        Ok(proof)
    }
}
