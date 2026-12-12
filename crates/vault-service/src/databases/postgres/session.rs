//! Own the verified PostgreSQL collection key and exact engine route.

use std::sync::Arc;

use vault_core::storage::envelope::CollectionKey;
use vault_protocol::database::Access;

use crate::{
    auth::ledger::Ledger,
    coordinator::{self, AuthenticationEvidence, Coordinator, DocumentTarget},
    sessions::ExecutionIdentity,
    windows_security::PinnedServiceDirectory,
};

use super::{
    Gateway,
    config::{ConfiguredServer, LoginScope},
    windows_credentials,
};

pub(crate) struct Prepared {
    pub target: DocumentTarget,
    pub access: Access,
    pub server: Arc<ConfiguredServer>,
    pub key: CollectionKey,
    pub evidence: AuthenticationEvidence,
    pub audit: Ledger,
    pub ledger_directory: PinnedServiceDirectory,
}

pub(crate) struct Session {
    target: DocumentTarget,
    caller: ExecutionIdentity,
    access: Access,
    server: Arc<ConfiguredServer>,
    key: CollectionKey,
    audit: Ledger,
    _ledger_directory: PinnedServiceDirectory,
}

impl Prepared {
    pub fn execution(&self) -> ExecutionIdentity {
        self.evidence.execution
    }

    pub fn activate(self, authority: &Coordinator) -> Result<Session, coordinator::Error> {
        let caller = self.execution();
        authority.activate(self.target.session, self.evidence)?;
        Ok(Session {
            target: self.target,
            caller,
            access: self.access,
            server: self.server,
            key: self.key,
            audit: self.audit,
            _ledger_directory: self.ledger_directory,
        })
    }
}

impl Session {
    pub async fn connect(&self, authority: Arc<Coordinator>) -> Option<Gateway<'_>> {
        if authority.database_access(self.caller, self.target) != Some(self.access) {
            return None;
        }
        self.audit.verify_database_audit().ok()?;
        let login =
            windows_credentials::load(&self.server, LoginScope::Connector(self.access)).ok()?;
        Gateway::connect(
            authority,
            self.target,
            self.caller,
            &self.key,
            login.endpoint(),
        )
        .await
        .ok()
        .map(|gateway| gateway.with_audit(&self.audit))
    }
}
