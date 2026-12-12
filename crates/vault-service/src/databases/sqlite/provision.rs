//! Initialize a dedicated SQLite collection from a fresh hardware approval.

use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{CollectionIdentity, RecipientIdentity, recovery::UnlockedPackage},
        sqlite::Store,
    },
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger::{DurableAssertion, Ledger, catalog::SetupRoute},
    coordinator::SetupScope,
    documents::{
        SavedVersion,
        provision::{self, FirstDocument, SetupAuthorization},
    },
};

use super::{IMAGE_NAME, image::EMPTY_SNAPSHOT};

/// Exact service-owned setup policy for one database generation.
pub struct ConfiguredSetup {
    pub operator: PrincipalId,
    pub credential: [u8; 16],
    pub recovery: RecipientIdentity,
    pub collection: CollectionIdentity,
    pub resource: ResourceId,
}

impl ConfiguredSetup {
    pub fn scope(&self) -> SetupScope {
        SetupScope {
            collection: self.collection,
            credential: self.credential,
            recovery: self.recovery,
            inventory: initial_image(self.collection, self.resource)
                .inventory_for(SetupRoute::Database),
        }
    }
}

/// Consume the exact database setup authorization. The image is created
/// from the SQLite adapter's canonical empty encoding in service memory.
pub fn initialize(
    ledger: &mut Ledger,
    store: &mut Store,
    assertion: DurableAssertion,
    package: &UnlockedPackage,
    configured: &ConfiguredSetup,
    authorization: SetupAuthorization<'_>,
) -> Result<SavedVersion, provision::Error> {
    if authorization.execution.principal != configured.operator
        || authorization.attempt.scope() != configured.scope()
    {
        authorization
            .authority
            .cancel_setup(authorization.attempt)
            .map_err(provision::Error::Authority)?;
        return Err(provision::Error::InvalidBinding);
    }
    provision::initialize_authorized(
        ledger,
        store,
        assertion,
        package,
        initial_image(configured.collection, configured.resource),
        EMPTY_SNAPSHOT.as_slice(),
        (authorization, SetupRoute::Database),
    )
}

fn initial_image(collection: CollectionIdentity, resource: ResourceId) -> FirstDocument<'static> {
    FirstDocument {
        collection,
        resource,
        name: IMAGE_NAME,
        length: EMPTY_SNAPSHOT.len() as u64,
        sha256: Sha256::digest(EMPTY_SNAPSHOT).into(),
    }
}
