//! Join the pinned database catalog, hardware prompt, and presence lease.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId,
    database::Access,
    prompt::{Binding, database},
};

use crate::{
    coordinator::{Coordinator, DocumentTarget},
    databases::{approval, postgres, sql_server, sqlite},
    ipc::windows::LaunchIdentity,
    isolation::windows::{ReadyProcess, SuspendedProcess},
    sessions::ExecutionIdentity,
};

use super::{
    ApprovalDeclined, ApprovalRequest,
    catalog::{Catalog, DatabaseBackend},
    enrollment::PromptLaunch,
    provider::ObservePresence,
};

pub(crate) enum Prepared {
    Sqlite(sqlite::approval::Prepared),
    Postgres(postgres::session::Prepared),
    SqlServer(sql_server::session::Prepared),
}

impl Prepared {
    pub(crate) fn binding(&self) -> (DocumentTarget, ExecutionIdentity) {
        match self {
            Self::Sqlite(approval) => (approval.target(), approval.execution()),
            Self::Postgres(approval) => (approval.target, approval.execution()),
            Self::SqlServer(approval) => (approval.target, approval.execution()),
        }
    }
}

pub struct Provider {
    pub catalog: Arc<Catalog>,
    pub prompt_profile: vault_protocol::ProfileId,
    pub prompt_executable: PathBuf,
    pub workspace_parent: PathBuf,
    pub observe_presence: Arc<ObservePresence>,
}

impl Provider {
    /// Approve and pin the restricted connector before it runs any code.
    pub(super) fn prepare(
        &self,
        authority: &Coordinator,
        launch: LaunchIdentity,
        request: ApprovalRequest,
    ) -> Result<(ReadyProcess, Prepared), ApprovalDeclined> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let intent = &request.intent;
        let execution = intent.execution;
        if launch.execution() != execution || self.prompt_profile == execution.profile {
            return Err(ApprovalDeclined);
        }
        let access = Access::from_operations(&intent.operations).ok_or(ApprovalDeclined)?;
        let [resource] = intent.resources.as_slice() else {
            return Err(ApprovalDeclined);
        };
        let attempt = request.attempt;
        let target = DocumentTarget {
            session: attempt.session,
            vault: intent.vault,
            resource: *resource,
        };
        #[cfg(test)]
        let trace = |stage| {
            if self
                .catalog
                .vaults
                .get(&target.vault)
                .is_some_and(|paths| paths.sql_server.contains_key(&target.resource))
            {
                crate::host::record_sql_fixture_stage(target.session, stage);
            }
        };
        #[cfg(test)]
        trace("sql-catalog-check");
        let mut inputs = self.catalog.resolve_database(intent, target)?;
        #[cfg(test)]
        trace("sql-catalog-accepted");
        let assertion = inputs
            .enrollment
            .request(attempt.challenge)
            .map_err(|_| ApprovalDeclined)?;

        let now = authority.now();
        let access_for_ms = remaining(intent.expires_at, now)?;
        let verify_for_ms = remaining(request.deadline.min(intent.expires_at), now)?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let offer = database::Offer {
            binding: Binding {
                id: RequestId(target.session.0),
                session: target.session,
                challenge: attempt.challenge,
            },
            scope: database::Scope {
                vault: target.vault,
                resource: target.resource,
                profile: execution.profile,
                access,
                user_label: inputs.user_label,
                vault_label: inputs.vault_label,
                connector_label: &inputs.profile.label,
                database_label: inputs.database_label,
                verify_for_ms,
                access_for_ms,
            },
            rp_id: assertion.rp_id(),
            credential: assertion.credential_id(),
            prf_input: assertion.prf_input(),
        };
        let interactive = request.interactive;
        let pending = || {
            authority
                .validate_worker_attachment(target.session, execution)
                .is_ok()
                && interactive.require_current().is_ok()
        };
        let native_proof = || {
            let prompt = PromptLaunch {
                profile: self.prompt_profile,
                executable: &self.prompt_executable,
                workspace_parent: &self.workspace_parent,
            };
            let (_relay, child, pipe) = prompt
                .start(&launch, request.cancellation)
                .map_err(|_| ApprovalDeclined)?;
            let proof = pipe
                .exchange_database(&offer, &inputs.enrollment, deadline, pending)
                .map_err(|_| ApprovalDeclined)?
                .ok_or(ApprovalDeclined)?;
            child
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| ApprovalDeclined)?;
            Ok(proof)
        };
        #[cfg(test)]
        let fixture = matches!(&inputs.backend, DatabaseBackend::SqlServer(_))
            .then(crate::host::installed::milestone_3_authenticator)
            .flatten();
        #[cfg(test)]
        let proof = if let Some(fixture) = fixture {
            if !pending() || Instant::now() >= deadline {
                return Err(ApprovalDeclined);
            }
            fixture
                .lock()
                .map_err(|_| ApprovalDeclined)?
                .verify_fixture_approval(
                    authority,
                    &inputs.enrollment,
                    attempt.challenge,
                    &assertion,
                )
                .ok_or(ApprovalDeclined)?
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;
        if !pending() {
            return Err(ApprovalDeclined);
        }
        #[cfg(test)]
        trace("sql-proof-accepted");
        let presence = (self.observe_presence)(
            authority,
            target.session,
            proof.recipient(),
            intent.presence_profile,
        )?;
        #[cfg(test)]
        trace("sql-presence-confirmed");
        let collection = inputs.entry.collection;
        let prepared = match inputs.backend {
            DatabaseBackend::Sqlite { store, directory } => sqlite::approval::Prepared::verify(
                authority,
                execution,
                sqlite::approval::Binding {
                    target,
                    access,
                    collection,
                    store,
                },
                &mut inputs.ledger,
                proof,
                presence,
            )
            .and_then(|prepared| {
                prepared.with_audit(inputs.ledger, [inputs.ledger_directory, directory])
            })
            .map(Prepared::Sqlite),
            DatabaseBackend::Postgres(server) => {
                let (key, evidence) = approval::verify_key(
                    authority,
                    execution,
                    approval::Scope {
                        target,
                        collection,
                        access,
                        route: approval::Route::Postgres(server.destination_binding()),
                    },
                    &mut inputs.ledger,
                    proof,
                    presence,
                    |_, _| Ok(()),
                )
                .map_err(|_| ApprovalDeclined)?;
                Ok(Prepared::Postgres(postgres::session::Prepared {
                    target,
                    access,
                    server,
                    key,
                    evidence,
                    audit: inputs.ledger,
                    ledger_directory: inputs.ledger_directory,
                }))
            }
            DatabaseBackend::SqlServer(server) => {
                let (key, evidence) = approval::verify_key(
                    authority,
                    execution,
                    approval::Scope {
                        target,
                        collection,
                        access,
                        route: approval::Route::SqlServer(server.destination_binding()),
                    },
                    &mut inputs.ledger,
                    proof,
                    presence,
                    |_, _| Ok(()),
                )
                .map_err(|_| ApprovalDeclined)?;
                Ok(Prepared::SqlServer(sql_server::session::Prepared {
                    target,
                    access,
                    server,
                    key,
                    evidence,
                    audit: inputs.ledger,
                    ledger_directory: inputs.ledger_directory,
                }))
            }
        }
        .map_err(|_| ApprovalDeclined)?;
        if !pending() {
            return Err(ApprovalDeclined);
        }
        #[cfg(test)]
        trace("sql-connector-start");
        // The checked image remains pinned by the resolver through
        // process creation and bootstrap of the still-suspended child.
        let mut connector =
            SuspendedProcess::start(launch, &inputs.profile.executable, &self.workspace_parent)
                .and_then(|child| child.prepare_connection(target.session))
                .map_err(|_| ApprovalDeclined)?;
        connector.bind_database_label(inputs.database_label);
        #[cfg(test)]
        trace("sql-connector-prepared");
        if !pending() {
            return Err(ApprovalDeclined);
        }
        Ok((connector, prepared))
    }
}

fn remaining(deadline: u64, now: u64) -> Result<u32, ApprovalDeclined> {
    let value = u32::try_from(deadline.saturating_sub(now)).map_err(|_| ApprovalDeclined)?;
    if value == 0 {
        return Err(ApprovalDeclined);
    }
    Ok(value)
}
