//! Durable denials for network-hosted file views.

use rusqlite::{Connection, OptionalExtension, params};
use vault_core::policy::PrincipalId;
use vault_protocol::{ResourceId, SessionId, VaultId};
use zeroize::Zeroizing;

use super::{
    Error, Ledger, LedgerKey,
    record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE hosted_share_denials(
        recipient BLOB NOT NULL CHECK(length(recipient)=16),
        resource BLOB NOT NULL CHECK(length(resource)=16),
        body BLOB NOT NULL,
        PRIMARY KEY(recipient,resource)
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXHSD\x01\0\0";
const PROOF_BYTES: usize = 32;

impl Ledger {
    pub fn hosted_view_allowed(
        &self,
        recipient: PrincipalId,
        resource: ResourceId,
    ) -> Result<bool, Error> {
        Ok(!denied(&self.connection, &self.key, recipient, resource)?)
    }

    /// Require an audit event before restoring hosted view eligibility.
    #[cfg(any(windows, test))]
    pub(crate) fn change_hosted_share_authorized(
        &mut self,
        authority: &super::Coordinator,
        removal: crate::coordinator::ShareRemoval,
        execution: super::ExecutionIdentity,
        proof: super::DurableAssertion,
    ) -> Result<(), Error> {
        use super::{PublishError, catalog, read, sharing::require_accepted};
        use crate::coordinator::ShareChange;
        use rusqlite::TransactionBehavior;
        use vault_protocol::broker::Mode;

        authority
            .require_share_removal(removal, execution)
            .map_err(Error::Authority)?;
        let scope = removal.scope();
        if !removal.hosted()
            || scope.mode != Mode::View
            || scope.owner.vault != self.key.vault
            || scope.owner != proof.recipient()
            || proof.challenge() != removal.challenge()
        {
            return Err(Error::ApprovalMismatch);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_accepted(&tx, &self.key, scope.owner, removal.challenge())?;
        let revoke = removal.change() == ShareChange::RevokeHosted;
        let (_, recipient) = read(&tx, &self.key, scope.recipient.record_id)?;
        if recipient.record.recipient != scope.recipient || (!revoke && recipient.revoked) {
            return Err(Error::ApprovalMismatch);
        }
        let (_, route) =
            catalog::read_approved_resource(&tx, &self.key, scope.resource, scope.owner.record_id)?;
        if !matches!(route, catalog::RouteAuthority::Owner) {
            return Err(Error::ApprovalMismatch);
        }
        let blocked = denied(&tx, &self.key, scope.recipient.principal, scope.resource)?;
        let changed = blocked != revoke;
        if changed {
            if revoke {
                stage_denial(
                    &tx,
                    &self.key,
                    scope.recipient.principal,
                    scope.resource,
                    scope.owner.principal,
                    removal.session(),
                )?;
            } else {
                tx.execute(
                    "DELETE FROM hosted_share_denials WHERE recipient=?1 AND resource=?2",
                    params![scope.recipient.principal.0, scope.resource.0],
                )?;
                super::database_audit::record_hosted_share_change(
                    &tx,
                    &self.key,
                    removal.session(),
                    scope,
                    false,
                )?;
            }
        }
        authority
            .commit_share_removal(removal, execution, || tx.commit())
            .map_err(|error| match error {
                PublishError::Authority(error) => Error::Authority(error),
                PublishError::Storage(error) => Error::DurabilityUnknown(error),
            })?;
        if changed && revoke {
            self.audit_hosted_share_revocation(removal.session(), scope);
        }
        Ok(())
    }
}

pub(super) fn stage_denial(
    connection: &Connection,
    key: &LedgerKey,
    recipient: PrincipalId,
    resource: ResourceId,
    owner: PrincipalId,
    session: SessionId,
) -> Result<(), Error> {
    if recipient.0 == [0; 16] || resource.0 == [0; 16] {
        return Err(Error::InvalidRecord);
    }
    if denied(connection, key, recipient, resource)? {
        return Ok(());
    }
    let mut proof = Zeroizing::new(Vec::with_capacity(PROOF_BYTES));
    proof.extend_from_slice(&owner.0);
    proof.extend_from_slice(&session.0);
    let body = seal_payload(key, HEADER, &context(key.vault, recipient, resource), proof)?;
    connection.execute(
        "INSERT INTO hosted_share_denials(recipient,resource,body) VALUES(?1,?2,?3)",
        params![recipient.0, resource.0, body],
    )?;
    Ok(())
}

fn denied(
    connection: &Connection,
    key: &LedgerKey,
    recipient: PrincipalId,
    resource: ResourceId,
) -> Result<bool, Error> {
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?3) FROM hosted_share_denials WHERE recipient=?1 AND resource=?2",
            params![
                recipient.0,
                resource.0,
                (PROOF_BYTES + SEALED_RECORD_OVERHEAD + 1) as i64
            ],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(body) = body {
        let proof = open_payload(key, HEADER, &context(key.vault, recipient, resource), &body)?;
        if proof.len() != PROOF_BYTES {
            return Err(Error::InvalidRecord);
        }
        return Ok(true);
    }
    Ok(false)
}

fn context(vault: VaultId, recipient: PrincipalId, resource: ResourceId) -> [u8; 56] {
    let mut bytes = [0; 56];
    bytes[..8].copy_from_slice(&HEADER);
    bytes[8..24].copy_from_slice(&vault.0);
    bytes[24..40].copy_from_slice(&recipient.0);
    bytes[40..].copy_from_slice(&resource.0);
    bytes
}
