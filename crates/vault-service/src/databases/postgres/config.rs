//! Protected PostgreSQL destination and login bindings.

use std::path::PathBuf;

use sha2::{Digest, Sha256};
use vault_protocol::{ResourceId, VaultId, database::Access};

use crate::databases::ConfiguredDatabase;

pub const MAX_CA_BYTES: usize = 8192;
pub const MAX_PASSWORD_BYTES: usize = 1024;

pub struct ConfiguredServer {
    pub database: ConfiguredDatabase,
    pub resource: ResourceId,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub trusted_ca_der: Vec<u8>,
    pub logins: [Option<ConfiguredLogin>; 5],
}

pub struct ConfiguredLogin {
    pub user: String,
    pub credential_directory: PathBuf,
    pub import_source: Option<PathBuf>,
}

pub(crate) struct ConfiguredAuditReceiver {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub trusted_ca_der: Vec<u8>,
    pub login: ConfiguredLogin,
}

impl ConfiguredAuditReceiver {
    pub(crate) fn credential_context(&self, vault: VaultId) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe postgres audit upload DPAPI v1");
        digest.update(vault.0);
        digest.update(super::destination_binding(
            &self.host,
            self.port,
            &self.name,
            &self.trusted_ca_der,
        ));
        digest.update(self.login.user.as_bytes());
        digest.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginScope {
    Connector(Access),
    Backup,
    Restore,
}

impl LoginScope {
    // These values are part of the existing DPAPI entropy encoding.
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Connector(Access::Read) => 0,
            Self::Connector(Access::Write) => 1,
            Self::Connector(Access::ReadWrite) => 2,
            Self::Backup => 3,
            Self::Restore => 4,
            Self::Connector(_) => 5,
        }
    }

    pub(crate) fn parse(label: &str) -> Option<Self> {
        match label {
            "read" => Some(Self::Connector(Access::Read)),
            "write" => Some(Self::Connector(Access::Write)),
            "read-write" => Some(Self::Connector(Access::ReadWrite)),
            "backup" => Some(Self::Backup),
            "restore" => Some(Self::Restore),
            _ => None,
        }
    }
}

pub(crate) fn valid_identifier(name: &str) -> bool {
    let bytes = name.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z' | b'_'))
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

impl ConfiguredServer {
    pub fn login(&self, access: Access) -> Option<&ConfiguredLogin> {
        self.scoped_login(LoginScope::Connector(access))
    }

    pub fn scoped_login(&self, scope: LoginScope) -> Option<&ConfiguredLogin> {
        self.logins.get(scope.index()).and_then(Option::as_ref)
    }

    pub fn destination_binding(&self) -> [u8; 32] {
        super::destination_binding(&self.host, self.port, &self.name, &self.trusted_ca_der)
    }

    /// DPAPI optional entropy binds the blob to one exact capability and
    /// destination. A connector image upgrade can retain that binding.
    pub fn credential_context(&self, scope: LoginScope, login: &ConfiguredLogin) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe postgres login DPAPI v1");
        digest.update(self.database.collection.vault.0);
        digest.update(self.resource.0);
        digest.update(self.database.collection.collection);
        digest.update(self.database.collection.key_id);
        digest.update([scope.index() as u8]);
        digest.update(self.port.to_le_bytes());
        digest.update(Sha256::digest(&self.trusted_ca_der));
        for text in [&self.host, &self.name, &login.user] {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text.as_bytes());
        }
        digest.finalize().into()
    }
}
