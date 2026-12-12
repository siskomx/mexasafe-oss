use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use vault_core::storage::{envelope::recovery::UnlockedPackage, sqlite::Head};
use vault_protocol::{
    RequestId,
    broker::import::FolderVerification,
    prompt::{Binding, migration as dialog},
};

use crate::documents::migration::{self, FolderSource, MigrationApproval};

use super::{
    Catalog, Error, InteractiveSession, LaunchIdentity, PendingSetup, PromptLaunch, RevokeReason,
    SetupAuthorization, SubmittedImport, coordinator,
};

pub(crate) struct FolderMigration<'a> {
    pub catalog: &'a Catalog,
    pub prompt: PromptLaunch<'a>,
    pub progress: &'a Mutex<Option<FolderVerification>>,
    #[cfg(test)]
    pub software_authenticator:
        Option<&'a Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>>,
}

impl FolderMigration<'_> {
    pub(in crate::host::broker) fn run_submitted(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        submitted: SubmittedImport,
    ) -> Result<Option<Head>, Error> {
        let SetupAuthorization {
            authority,
            attempt,
            execution,
        } = pending.authorization;
        authority
            .require_setup(attempt, execution)
            .map_err(Error::Authority)?;
        let package = submitted
            .key
            .unlock(attempt.scope().recovery, &submitted.encrypted_package)
            .map_err(Error::Package)?;
        drop(submitted.key);
        self.run_admitted(
            caller,
            pending,
            &submitted.path,
            &package,
            submitted.reviewed_inventory,
        )
    }

    fn run_admitted(
        &self,
        caller: &LaunchIdentity,
        pending: PendingSetup<'_>,
        path: &str,
        package: &UnlockedPackage,
        reviewed_inventory: Option<[u8; 32]>,
    ) -> Result<Option<Head>, Error> {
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
        let scope = attempt.scope();
        if caller.execution() != execution || package.recipient_key().identity() != scope.recovery {
            return Err(Error::Binding);
        }
        let interactive = caller
            .with_operator(|| InteractiveSession::observe(execution.windows_session))
            .map_err(|_| Error::Interactive(RevokeReason::LifecycleUncertain))?
            .map_err(Error::Interactive)?;
        let mut inputs = self
            .catalog
            .resolve_folder_migration(authority, attempt, execution)
            .map_err(Error::Source)?;
        let current_as_operator = || {
            authority.require_setup(attempt, execution).is_ok()
                && interactive.require_current().is_ok()
        };
        let current = || caller.with_operator(current_as_operator).unwrap_or(false);
        let source = caller.migration_source(path).map_err(Error::NativeSource)?;
        let inventory = source
            .rescan(&current_as_operator)
            .map_err(Error::NativeSource)?;
        if reviewed_inventory.is_some_and(|reviewed| inventory.fingerprint() != reviewed) {
            return Err(Error::FolderSourceChanged);
        }
        if !inventory.matches_fingerprint(scope.inventory) {
            return Err(Error::Migration(migration::StageError::InventoryMismatch));
        }
        if inputs
            .configured
            .resources
            .resolve(&inventory, scope.inventory)
            .is_none()
        {
            return Err(Error::Migration(migration::StageError::ResourceMapping));
        }
        if inputs
            .ledger
            .folder_checkpoint(scope.collection)
            .map_err(Error::Ledger)?
            .is_none()
        {
            migration::check_inventory_capacity(
                &inputs.store,
                &inventory,
                &migration::available_space,
                inputs.configured.reserve_bytes,
            )
            .map_err(|error| Error::Migration(migration::StageError::Preflight(error)))?;
        }

        let remaining = expires.saturating_sub(authority.now());
        if remaining == 0 || !current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        let request = inputs
            .enrollment
            .request(attempt.challenge())
            .map_err(Error::Request)?;
        let offer = dialog::Offer {
            binding: Binding {
                id: RequestId(attempt.session().0),
                session: attempt.session(),
                challenge: attempt.challenge(),
            },
            scope: dialog::Scope {
                vault: scope.collection.vault,
                collection: scope.collection.collection,
                key_id: scope.collection.key_id,
                inventory: scope.inventory,
                entries: inventory.entry_count() as u32,
                bytes: inventory.total_bytes(),
                verify_for_ms: remaining as u32,
                user_label: inputs.operator_label,
                vault_label: inputs.vault_label,
                folder_label: &inputs.configured.folder_label,
            },
            rp_id: request.rp_id(),
            credential: request.credential_id(),
            prf_input: request.prf_input(),
        };
        let native_proof = || {
            let deadline = Instant::now() + Duration::from_millis(remaining);
            let (_relay, child, pipe) = self
                .prompt
                .start(caller, cancellation)
                .map_err(Error::Launch)?;
            let proof = pipe
                .exchange_migration(&offer, &inputs.enrollment, deadline, current)
                .map_err(Error::Exchange)?;
            child
                .wait_for_exit(
                    Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
                )
                .map_err(Error::PromptExit)?;
            Ok::<_, Error>(proof)
        };
        #[cfg(test)]
        let proof = if let Some(authenticator) = self.software_authenticator {
            super::fixture_setup_approval(
                authenticator,
                authorization,
                &inputs.enrollment,
                &request,
            )?
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;
        let Some(verified) = proof else {
            return Ok(None);
        };
        caller
            .with_operator(|| interactive.require_current())
            .map_err(|_| Error::Interactive(RevokeReason::LifecycleUncertain))?
            .map_err(Error::Interactive)?;
        authority
            .require_setup(attempt, execution)
            .map_err(Error::Authority)?;
        let assertion = inputs
            .ledger
            .accept(attempt.challenge(), verified)
            .map_err(Error::Ledger)?;
        let total = inventory.file_count();
        if let Ok(mut progress) = self.progress.lock() {
            *progress = Some(FolderVerification { verified: 0, total });
        }
        #[cfg(test)]
        let interrupt = self
            .software_authenticator
            .and_then(|_| crate::host::installed::folder_first_fixture_root())
            .map(|root| {
                root.join(format!(
                    "interrupt-migration-{:032x}",
                    u128::from_be_bytes(scope.collection.collection),
                ))
            });
        let file_verified = || {
            if let Ok(mut progress) = self.progress.lock()
                && let Some(progress) = progress.as_mut()
            {
                progress.verified += 1;
            }
            #[cfg(test)]
            if let Some(marker) = &interrupt
                && std::fs::remove_file(marker).is_ok()
            {
                // The file and its checkpoint are already durable at this callback.
                let _ = authority.cancel_setup(attempt);
                crate::host::audit_events::record_office_fixture_stage(
                    attempt.session().0,
                    "migration canceled after committing a file checkpoint",
                );
            }
        };
        migration::migrate_folder(
            &mut inputs.ledger,
            &mut inputs.store,
            assertion,
            &inventory,
            &source,
            MigrationApproval {
                authorization,
                package,
                available_space: &migration::available_space,
                reserve_bytes: inputs.configured.reserve_bytes,
                resources: &inputs.configured.resources,
                file_verified: &file_verified,
            },
        )
        .map(Some)
        .map_err(|error| match error {
            migration::StageError::InventoryMismatch
            | migration::StageError::Source(
                crate::ipc::windows::ImportSourceError::ChangedDuringScan(_),
            ) => Error::FolderSourceChanged,
            error => Error::Migration(error),
        })
    }
}
