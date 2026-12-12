//! Gate SQLite key release on a verified assertion, exact scope, and presence.

use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    sqlite::Store,
};
use vault_protocol::database::Access;

use crate::{
    auth::{ledger::Ledger, presence::Observation, verify::VerifiedAssertion},
    coordinator::{self, AuthenticationEvidence, Coordinator, DocumentTarget},
    sessions::{Denied, ExecutionIdentity},
};

pub use crate::databases::approval::Error;

use super::{Gateway, read_database};

pub struct Binding {
    pub target: DocumentTarget,
    pub collection: CollectionIdentity,
    pub access: Access,
    pub store: Store,
}

pub struct Prepared {
    database: SessionDatabase,
    evidence: AuthenticationEvidence,
}

pub struct SessionDatabase {
    target: DocumentTarget,
    store: Store,
    key: CollectionKey,
    audit: Option<Ledger>,
    #[cfg(windows)]
    _storage_pins: Option<Box<[crate::windows_security::PinnedServiceDirectory; 2]>>,
}

impl Prepared {
    pub fn verify(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: Observation,
    ) -> Result<Self, Error> {
        if binding.store.scope() != binding.collection {
            return Err(Error::Authority(coordinator::Error::Denied(
                Denied::InvalidApproval,
            )));
        }
        let (key, evidence) = crate::databases::approval::verify_key(
            authority,
            execution,
            crate::databases::approval::Scope {
                target: binding.target,
                collection: binding.collection,
                access: binding.access,
                route: crate::databases::approval::Route::Sqlite,
            },
            ledger,
            assertion,
            presence,
            |key, check| {
                read_database(&binding.store, key, binding.target.resource, || {
                    check().map_err(super::Error::Authority)
                })
                .map(|_| ())
                .map_err(Error::Storage)
            },
        )?;
        Ok(Self {
            database: SessionDatabase {
                target: binding.target,
                store: binding.store,
                key,
                audit: None,
                #[cfg(windows)]
                _storage_pins: None,
            },
            evidence,
        })
    }

    #[cfg(windows)]
    pub(crate) fn with_audit(
        mut self,
        ledger: Ledger,
        directories: [crate::windows_security::PinnedServiceDirectory; 2],
    ) -> Result<Self, Error> {
        ledger.verify_database_audit().map_err(Error::Ledger)?;
        self.database.audit = Some(ledger);
        self.database._storage_pins = Some(Box::new(directories));
        Ok(self)
    }

    #[cfg(windows)]
    pub(crate) fn target(&self) -> DocumentTarget {
        self.database.target
    }

    #[cfg(windows)]
    pub(crate) fn execution(&self) -> ExecutionIdentity {
        self.evidence.execution
    }

    /// Hand the prepared database to the worker for the verified execution.
    pub fn activate(self, authority: &Coordinator) -> Result<SessionDatabase, coordinator::Error> {
        authority.activate(self.database.target.session, self.evidence)?;
        Ok(self.database)
    }
}

impl SessionDatabase {
    pub fn gateway<'a>(
        &'a mut self,
        authority: &'a Coordinator,
        caller: ExecutionIdentity,
    ) -> Result<Gateway<'a>, super::Error> {
        Gateway::bind(authority, self.target, caller, &mut self.store, &self.key)
            .map(|gateway| gateway.with_audit(self.audit.as_ref()))
    }
}
