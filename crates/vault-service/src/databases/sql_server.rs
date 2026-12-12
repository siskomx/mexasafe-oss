//! SQL Server policy and service-owned connector.

use std::{collections::BTreeMap, path::PathBuf};

use sha2::{Digest, Sha256};
use vault_protocol::{ResourceId, database::Access};

use super::ConfiguredDatabase;

#[cfg(windows)]
mod maintenance;
#[cfg(windows)]
#[allow(unsafe_code)]
mod odbc;
#[cfg(windows)]
mod records;
#[cfg(windows)]
pub(crate) mod session;

pub(crate) struct ConfiguredServer {
    pub database: ConfiguredDatabase,
    pub resource: ResourceId,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub control_database: Option<String>,
    pub logins: BTreeMap<LoginScope, ConfiguredLogin>,
}

pub(crate) struct ConfiguredLogin {
    pub user: String,
    pub directory: PathBuf,
    pub import_source: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum LoginScope {
    Read,
    Create,
    Update,
    Delete,
    Backup,
    Restore,
}

impl LoginScope {
    pub(crate) fn parse(label: &str) -> Option<Self> {
        Some(match label {
            "read" => Self::Read,
            "create" => Self::Create,
            "update" => Self::Update,
            "delete" => Self::Delete,
            "backup" => Self::Backup,
            "restore" => Self::Restore,
            _ => return None,
        })
    }

    pub(crate) fn for_access(access: Access) -> Option<Self> {
        Some(match access {
            Access::Read => Self::Read,
            Access::Create => Self::Create,
            Access::Update => Self::Update,
            Access::Delete => Self::Delete,
            Access::Backup => Self::Backup,
            Access::Restore => Self::Restore,
            Access::Write | Access::ReadWrite => return None,
        })
    }

    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Backup => "backup",
            Self::Restore => "restore",
        }
    }
}

impl ConfiguredServer {
    pub(crate) fn login(&self, access: Access) -> Option<&ConfiguredLogin> {
        if matches!(access, Access::Backup | Access::Restore) && self.control_database.is_none() {
            return None;
        }
        self.logins.get(&LoginScope::for_access(access)?)
    }

    #[cfg(windows)]
    pub(crate) fn connection_database(&self, access: Access) -> Option<&str> {
        match access {
            Access::Backup | Access::Restore => self.control_database.as_deref(),
            _ => Some(&self.name),
        }
    }

    pub(crate) fn destination_binding(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mexasafe SQL Server destination 1");
        hash.update(self.database.collection.vault.0);
        hash.update(self.database.collection.collection);
        hash.update(self.database.collection.key_id);
        hash.update(self.resource.0);
        hash.update(self.port.to_le_bytes());
        for value in [&self.host, &self.name] {
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
        if let Some(database) = &self.control_database {
            hash.update([1]);
            hash.update((database.len() as u64).to_le_bytes());
            hash.update(database.as_bytes());
        } else {
            hash.update([0]);
        }
        hash.finalize().into()
    }

    fn credential_binding(&self, scope: LoginScope, login: &ConfiguredLogin) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mexasafe SQL Server credential 1");
        hash.update(self.destination_binding());
        hash.update([scope.label().len() as u8]);
        hash.update(scope.label());
        hash.update(login.user.as_bytes());
        hash.finalize().into()
    }
}

pub(crate) fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub(crate) fn valid_identifier(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphabetic()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(windows)]
pub(crate) mod credentials {
    use zeroize::Zeroizing;

    use crate::{
        auth::ledger::windows_key::{self, Error},
        ipc::windows::service_user_sid,
        windows_security::{create_service_directory, pin_fixed_ancestors, pin_service_directory},
    };

    use super::{ConfiguredServer, LoginScope};

    const MAX_PASSWORD_BYTES: usize = 512;
    const FILE_NAME: &str = "sqlserver.login";
    const HEADER: [u8; 8] = *b"MXSQL\x01\0\0";

    pub(super) fn read(
        server: &ConfiguredServer,
        scope: LoginScope,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let login = server.logins.get(&scope).ok_or(Error::InvalidBlob)?;
        let owner = service_user_sid().map_err(Error::Identity)?;
        let _directory = pin_service_directory(&login.directory, &owner)?;
        let password = windows_key::read_protected_file(
            &login.directory.join(FILE_NAME),
            &HEADER,
            &server.credential_binding(scope, login),
            MAX_PASSWORD_BYTES,
        )?;
        check_password(&password)?;
        Ok(password)
    }

    pub(crate) fn import(server: &ConfiguredServer, scope: LoginScope) -> Result<(), Error> {
        let login = server.logins.get(&scope).ok_or(Error::InvalidBlob)?;
        let source = login.import_source.as_ref().ok_or(Error::InvalidPath)?;
        let owner = service_user_sid().map_err(Error::Identity)?;
        let _source = pin_service_directory(source.parent().ok_or(Error::InvalidPath)?, &owner)?;
        let mut secret = windows_key::read_private_material(source, MAX_PASSWORD_BYTES)?;
        check_password(&secret)?;
        let _ancestors = pin_fixed_ancestors(&login.directory)?;
        let _directory = create_service_directory(&login.directory, &owner)?;
        windows_key::write_protected_file(
            &login.directory.join(FILE_NAME),
            &HEADER,
            &server.credential_binding(scope, login),
            &mut secret,
        )?;
        if read(server, scope)?.as_slice() != secret.as_slice() {
            return Err(Error::InvalidBlob);
        }
        Ok(())
    }

    fn check_password(password: &[u8]) -> Result<(), Error> {
        let password = std::str::from_utf8(password).map_err(|_| Error::InvalidBlob)?;
        if password.is_empty() || password.chars().any(char::is_control) {
            return Err(Error::InvalidBlob);
        }
        Ok(())
    }
}
