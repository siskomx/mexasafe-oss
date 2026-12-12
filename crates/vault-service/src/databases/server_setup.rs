//! Hardware-approved enrollment of a server database collection key.

use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{CollectionIdentity, RecipientIdentity, recovery::UnlockedPackage},
        object::VersionId,
    },
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger::{self, DurableAssertion, Ledger},
    coordinator::{PublishError, SetupScope},
    documents::provision::{Error, SetupAuthorization},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Engine {
    Postgres,
    SqlServer,
}

pub struct ConfiguredSetup {
    pub engine: Engine,
    pub operator: PrincipalId,
    pub credential: [u8; 16],
    pub recovery: RecipientIdentity,
    pub collection: CollectionIdentity,
    pub resource: ResourceId,
    pub destination: [u8; 32],
}

impl ConfiguredSetup {
    pub fn scope(&self) -> SetupScope {
        let mut inventory = Sha256::new();
        inventory.update(match self.engine {
            Engine::Postgres => b"Mexasafe initial PostgreSQL collection v1".as_slice(),
            Engine::SqlServer => b"Mexasafe initial SQL Server collection v1".as_slice(),
        });
        inventory.update(self.resource.0);
        inventory.update(self.destination);
        SetupScope {
            collection: self.collection,
            credential: self.credential,
            recovery: self.recovery,
            inventory: inventory.finalize().into(),
        }
    }
}

/// The first local publication creates both envelopes, the exact engine
/// route, and its receipt in one transaction. It sends no engine writes.
pub fn initialize(
    ledger: &mut Ledger,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    configured: &ConfiguredSetup,
    authorization: SetupAuthorization<'_>,
) -> Result<VersionId, Error> {
    let SetupAuthorization {
        authority,
        attempt,
        execution,
    } = authorization;
    authority
        .require_setup(attempt, execution)
        .map_err(Error::Authority)?;
    let scope = configured.scope();
    let result = (|| {
        let recipient = credential.recipient();
        let recovery = package.recipient_key();
        if !attempt.is_database()
            || execution.principal != configured.operator
            || attempt.scope() != scope
            || credential.challenge() != attempt.challenge()
            || recipient.principal != configured.operator
            || recipient.record_id != scope.credential
            || recovery.identity() != scope.recovery
        {
            return Err(Error::InvalidBinding);
        }
        let credential = credential.into_recipient_key().map_err(Error::Envelope)?;
        let publish = |tx: rusqlite::Transaction<'_>, receipt| {
            authority
                .commit_setup(attempt, execution, || tx.commit())
                .map_err(|error| match error {
                    PublishError::Authority(error) => ledger::Error::Authority(error),
                    PublishError::Storage(error) => ledger::Error::DurabilityUnknown(error),
                })?;
            Ok(receipt)
        };
        match configured.engine {
            Engine::Postgres => ledger.publish_postgres_setup(
                configured.resource,
                scope,
                configured.destination,
                &credential,
                recovery,
                publish,
            ),
            Engine::SqlServer => ledger.publish_sqlserver_setup(
                configured.resource,
                scope,
                configured.destination,
                &credential,
                recovery,
                publish,
            ),
        }
        .map_err(|error| match error {
            ledger::Error::Authority(error) => Error::Authority(error),
            error => Error::Ledger(error),
        })
    })();
    if result.is_err() {
        authority.cancel_setup(attempt).map_err(Error::Authority)?;
    }
    result
}
