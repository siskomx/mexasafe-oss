//! Resolve the protected database route and pin the configured connector image.

use std::sync::Arc;

use crate::{
    databases::sql_server,
    windows_security::{
        PinnedApplication, PinnedServiceDirectory, pin_application_image, pin_service_directory,
    },
};
use vault_protocol::{ResourceId, VaultId, database::Access};

use super::{
    ApprovalDeclined, ApprovalIntent, Catalog, ConfiguredDatabase, ConfiguredServer,
    ConnectorProfile, CurrentEnrollment, DocumentTarget, Ledger, Store, ledger, service_user_sid,
    windows_key,
};

#[expect(
    clippy::large_enum_variant,
    reason = "the short-lived backend owns its SQLite connection and directory pin"
)]
pub(in crate::host::broker) enum DatabaseBackend {
    Sqlite {
        store: Store,
        directory: PinnedServiceDirectory,
    },
    Postgres(Arc<ConfiguredServer>),
    SqlServer(Arc<sql_server::ConfiguredServer>),
}

pub(crate) enum ConfiguredRoute<'a> {
    Sqlite,
    Postgres(&'a Arc<ConfiguredServer>),
    SqlServer(&'a Arc<sql_server::ConfiguredServer>),
}

pub(in crate::host::broker) struct DatabaseSources<'a> {
    pub ledger: Ledger,
    pub backend: DatabaseBackend,
    pub enrollment: CurrentEnrollment,
    pub entry: ledger::catalog::Resource,
    pub profile: &'a ConnectorProfile,
    pub vault_label: &'a str,
    pub database_label: &'a str,
    pub user_label: &'a str,
    _image: PinnedApplication,
    pub(in crate::host::broker) ledger_directory: PinnedServiceDirectory,
}

impl Catalog {
    pub(crate) fn configured_database(
        &self,
        vault: VaultId,
        resource: ResourceId,
        access: Access,
    ) -> Option<(&ConfiguredDatabase, ConfiguredRoute<'_>)> {
        let vault = self.vaults.get(&vault)?;
        match (
            vault.databases.get(&resource),
            vault.postgres.get(&resource),
            vault.sql_server.get(&resource),
        ) {
            (Some(database), None, None) if !Access::SCOPED_WRITE.contains(&access) => {
                Some((database, ConfiguredRoute::Sqlite))
            }
            (None, Some(server), None)
                if server.resource == resource && server.login(access).is_some() =>
            {
                Some((&server.database, ConfiguredRoute::Postgres(server)))
            }
            (None, None, Some(server))
                if server.resource == resource && server.login(access).is_some() =>
            {
                Some((&server.database, ConfiguredRoute::SqlServer(server)))
            }
            _ => None,
        }
    }

    /// Load a database route for a trusted connector execution. The caller
    /// must still verify the connector process, hardware proof, and approval.
    pub(in crate::host::broker) fn resolve_database(
        &self,
        intent: &ApprovalIntent,
        target: DocumentTarget,
    ) -> Result<DatabaseSources<'_>, ApprovalDeclined> {
        if intent.vault != target.vault || intent.resources.as_slice() != [target.resource] {
            return Err(ApprovalDeclined);
        }
        let vault = self.vaults.get(&target.vault).ok_or(ApprovalDeclined)?;
        let access = Access::from_operations(&intent.operations).ok_or(ApprovalDeclined)?;
        let (database, server) = self
            .configured_database(target.vault, target.resource, access)
            .ok_or(ApprovalDeclined)?;
        if database.connector != intent.execution.profile {
            return Err(ApprovalDeclined);
        }
        let profile = self
            .database_connectors
            .get(&database.connector)
            .filter(|profile| profile.sha256 != [0; 32])
            .ok_or(ApprovalDeclined)?;
        let user_label = self
            .users
            .get(&intent.execution.principal)
            .ok_or(ApprovalDeclined)?;
        let image = pin_application_image(&profile.executable, Some(profile.sha256))
            .map_err(|_| ApprovalDeclined)?;
        let owner = service_user_sid().map_err(|_| ApprovalDeclined)?;
        let ledger_directory =
            pin_service_directory(&vault.ledger_directory, &owner).map_err(|_| ApprovalDeclined)?;
        let ledger = windows_key::open(&vault.ledger_directory, target.vault)
            .map_err(|_| ApprovalDeclined)?;
        let (entry, backend) = match server {
            ConfiguredRoute::Postgres(server) => {
                let entry = ledger
                    .postgres_resource(
                        target.resource,
                        intent.credential,
                        intent.execution.principal,
                        database.collection,
                        server.destination_binding(),
                    )
                    .map_err(|_| ApprovalDeclined)?;
                (entry, DatabaseBackend::Postgres(Arc::clone(server)))
            }
            ConfiguredRoute::SqlServer(server) => {
                let entry = ledger
                    .sqlserver_resource(
                        target.resource,
                        intent.credential,
                        intent.execution.principal,
                        database.collection,
                        server.destination_binding(),
                    )
                    .map_err(|_| ApprovalDeclined)?;
                (entry, DatabaseBackend::SqlServer(Arc::clone(server)))
            }
            ConfiguredRoute::Sqlite => {
                let entry = ledger
                    .database_resource(
                        target.resource,
                        intent.credential,
                        intent.execution.principal,
                        database.collection,
                    )
                    .map_err(|_| ApprovalDeclined)?;
                let path = vault
                    .collections
                    .get(&database.collection.collection)
                    .ok_or(ApprovalDeclined)?;
                let directory =
                    pin_service_directory(path.parent().ok_or(ApprovalDeclined)?, &owner)
                        .map_err(|_| ApprovalDeclined)?;
                let store = Store::open(path, database.collection).map_err(|_| ApprovalDeclined)?;
                (entry, DatabaseBackend::Sqlite { store, directory })
            }
        };
        let enrollment = ledger
            .current(intent.credential)
            .map_err(|_| ApprovalDeclined)?;
        Ok(DatabaseSources {
            ledger,
            backend,
            enrollment,
            entry,
            profile,
            vault_label: vault.registration.as_ref().ok_or(ApprovalDeclined)?.label(),
            database_label: &database.label,
            user_label,
            _image: image,
            ledger_directory,
        })
    }
}
