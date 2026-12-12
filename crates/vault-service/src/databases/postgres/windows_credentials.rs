//! Windows service-account custody for PostgreSQL credentials.

use vault_protocol::VaultId;
use zeroize::Zeroizing;

use crate::{
    auth::ledger::windows_key::{self, Error},
    ipc::windows::service_user_sid,
    windows_security::{create_service_directory, pin_fixed_ancestors, pin_service_directory},
};

use super::{
    Endpoint,
    config::{
        ConfiguredAuditReceiver, ConfiguredLogin, ConfiguredServer, LoginScope, MAX_PASSWORD_BYTES,
    },
};

const FILE_NAME: &str = "postgres.login";
const HEADER: [u8; 8] = *b"MXPGLG\x01\0";

/// Bind the login to an approved resource without copying its password into
/// ordinary memory owned by the service wrapper.
pub struct LoadedLogin<'a> {
    host: &'a str,
    port: u16,
    database: &'a str,
    user: &'a str,
    trusted_ca_der: &'a [u8],
    password: Zeroizing<Vec<u8>>,
}

impl LoadedLogin<'_> {
    pub fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            host: self.host,
            port: self.port,
            database: self.database,
            user: self.user,
            password: &self.password,
            trusted_ca_der: self.trusted_ca_der,
        }
    }
}

pub fn load(server: &ConfiguredServer, scope: LoginScope) -> Result<LoadedLogin<'_>, Error> {
    let login = server.scoped_login(scope).ok_or(Error::InvalidBlob)?;
    Ok(LoadedLogin {
        host: &server.host,
        port: server.port,
        database: &server.name,
        user: &login.user,
        trusted_ca_der: &server.trusted_ca_der,
        password: read_password(login, &server.credential_context(scope, login))?,
    })
}

pub(crate) fn load_audit(
    receiver: &ConfiguredAuditReceiver,
    vault: VaultId,
) -> Result<LoadedLogin<'_>, Error> {
    Ok(LoadedLogin {
        host: &receiver.host,
        port: receiver.port,
        database: &receiver.name,
        user: &receiver.login.user,
        trusted_ca_der: &receiver.trusted_ca_der,
        password: read_password(&receiver.login, &receiver.credential_context(vault))?,
    })
}

fn read_password(login: &ConfiguredLogin, context: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let owner = service_user_sid().map_err(Error::Identity)?;
    let _directory = pin_service_directory(&login.credential_directory, &owner)?;
    windows_key::read_protected_file(
        &login.credential_directory.join(FILE_NAME),
        &HEADER,
        context,
        MAX_PASSWORD_BYTES,
    )
}

/// Import once from a separately staged service-owned file. The destination
/// directory must be new. The operator retains control of the staged copy.
pub(crate) fn seal_login(server: &ConfiguredServer, scope: LoginScope) -> Result<(), Error> {
    let login = server.scoped_login(scope).ok_or(Error::InvalidBlob)?;
    seal_password(login, &server.credential_context(scope, login))
}

pub(crate) fn seal_audit(receiver: &ConfiguredAuditReceiver, vault: VaultId) -> Result<(), Error> {
    seal_password(&receiver.login, &receiver.credential_context(vault))
}

fn seal_password(login: &ConfiguredLogin, context: &[u8; 32]) -> Result<(), Error> {
    let source = login.import_source.as_ref().ok_or(Error::InvalidPath)?;
    let owner = service_user_sid().map_err(Error::Identity)?;
    let parent = source.parent().ok_or(Error::InvalidPath)?;
    let _source = pin_service_directory(parent, &owner)?;
    let mut password = windows_key::read_private_material(source, MAX_PASSWORD_BYTES)?;
    let _ancestors = pin_fixed_ancestors(&login.credential_directory)?;
    let _directory = create_service_directory(&login.credential_directory, &owner)?;
    windows_key::write_protected_file(
        &login.credential_directory.join(FILE_NAME),
        &HEADER,
        context,
        &mut password,
    )?;
    let verified = read_password(login, context)?;
    if verified.as_slice() != password.as_slice() {
        return Err(Error::InvalidBlob);
    }
    Ok(())
}
