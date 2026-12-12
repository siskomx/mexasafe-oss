//! Keep installed audit upload tokens in service-account DPAPI custody.

use sha2::{Digest, Sha256};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use crate::{
    auth::ledger::windows_key::{self, Error},
    installed_policy::AuditTlsReceiver,
    windows_security::{create_service_directory, pin_fixed_ancestors, pin_service_directory},
};

const TOKEN_BYTES: usize = 32;
const FILE_NAME: &str = "audit-upload.sealed";
const HEADER: [u8; 8] = *b"MXAUDTK1";

pub(crate) fn load(
    receiver: &AuditTlsReceiver,
    vault: VaultId,
    owner: &str,
) -> Result<Zeroizing<[u8; TOKEN_BYTES]>, Error> {
    let _directory = pin_service_directory(&receiver.credential_directory, owner)?;
    let bytes = windows_key::read_protected_file(
        &receiver.credential_directory.join(FILE_NAME),
        &HEADER,
        &context(receiver, vault),
        TOKEN_BYTES,
    )?;
    require_token(&bytes)?;
    let mut token = Zeroizing::new([0; TOKEN_BYTES]);
    token.copy_from_slice(&bytes);
    Ok(token)
}

pub(crate) fn seal(receiver: &AuditTlsReceiver, vault: VaultId, owner: &str) -> Result<(), Error> {
    let source = receiver.import_source.as_ref().ok_or(Error::InvalidPath)?;
    let _source = pin_service_directory(source.parent().ok_or(Error::InvalidPath)?, owner)?;
    let mut token = windows_key::read_private_material(source, TOKEN_BYTES)?;
    require_token(&token)?;

    let _ancestors = pin_fixed_ancestors(&receiver.credential_directory)?;
    let _directory = create_service_directory(&receiver.credential_directory, owner)?;
    windows_key::write_protected_file(
        &receiver.credential_directory.join(FILE_NAME),
        &HEADER,
        &context(receiver, vault),
        &mut token,
    )?;
    if load(receiver, vault, owner)?.as_slice() != token.as_slice() {
        return Err(Error::InvalidBlob);
    }
    Ok(())
}

fn require_token(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() != TOKEN_BYTES || bytes == [0; TOKEN_BYTES] {
        return Err(Error::InvalidBlob);
    }
    Ok(())
}

fn context(receiver: &AuditTlsReceiver, vault: VaultId) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Mexasafe installed managed audit upload token 1");
    digest.update(vault.0);
    digest.update(receiver.leaf);
    digest.update(receiver.name.as_bytes());
    digest.finalize().into()
}
