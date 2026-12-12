//! Publish a scoped catalog route using both parties' fresh hardware proofs.

use rusqlite::{Connection, TransactionBehavior, params};
use vault_core::storage::envelope::RecipientIdentity;

use crate::{
    coordinator::{Coordinator, PublishError, ShareAttempt, ShareRemoval},
    sessions::ExecutionIdentity,
};

use super::{DurableAssertion, Error, Ledger, LedgerKey, catalog, read};

impl Ledger {
    /// Requires two distinct proofs durably accepted by this vault. The
    /// coordinator serializes the final catalog transaction with revocation
    /// and policy changes. Ordinary access still requires its own approval.
    pub fn share_authorized(
        &mut self,
        authority: &Coordinator,
        attempt: ShareAttempt,
        owner: ExecutionIdentity,
        recipient: ExecutionIdentity,
        owner_proof: DurableAssertion,
        recipient_proof: DurableAssertion,
    ) -> Result<(), Error> {
        authority
            .require_share(attempt, owner, recipient)
            .map_err(Error::Authority)?;
        let scope = attempt.scope();
        let owner_challenge = attempt.owner_challenge();
        let recipient_challenge = attempt.recipient_challenge();
        if scope.owner.vault != self.key.vault
            || scope.owner != owner_proof.recipient()
            || scope.recipient != recipient_proof.recipient()
            || owner_proof.challenge() != owner_challenge
            || recipient_proof.challenge() != recipient_challenge
        {
            return Err(Error::ApprovalMismatch);
        }
        let source_key = owner_proof
            .into_recipient_key()
            .map_err(|_| Error::Authentication)?;
        let target_key = recipient_proof
            .into_recipient_key()
            .map_err(|_| Error::Authentication)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_accepted(&tx, &self.key, scope.owner, owner_challenge)?;
        require_accepted(&tx, &self.key, scope.recipient, recipient_challenge)?;
        let (mut entry, cap) =
            catalog::read_approved_resource(&tx, &self.key, scope.resource, scope.owner.record_id)?;
        if !cap.permits(scope.mode) {
            return Err(Error::ApprovalMismatch);
        }
        match catalog::read_approved_resource(
            &tx,
            &self.key,
            scope.resource,
            scope.recipient.record_id,
        ) {
            Ok(_) => return Err(Error::ExistingResource),
            Err(Error::MissingResource) => {}
            Err(error) => return Err(error),
        }
        let key = source_key
            .unwrap_collection(entry.collection, &entry.envelope)
            .map_err(|_| Error::Authentication)?;
        entry.envelope = target_key
            .wrap_collection(&key)
            .map_err(|_| Error::Authentication)?;
        catalog::insert_initial(
            &tx,
            &self.key,
            scope.resource,
            scope.recipient.record_id,
            entry,
            catalog::RouteAuthority::Shared {
                owner: scope.owner.principal,
                mode: scope.mode,
            },
        )?;
        authority
            .commit_share(attempt, owner, recipient, || tx.commit())
            .map_err(|error| match error {
                PublishError::Authority(error) => Error::Authority(error),
                PublishError::Storage(error) => Error::DurabilityUnknown(error),
            })
    }
    #[cfg(windows)]
    pub(crate) fn share_removal_resource(
        &self,
        resource: vault_protocol::ResourceId,
        owner: [u8; 16],
        recipient: [u8; 16],
        issuer: vault_core::policy::PrincipalId,
        expected_mode: vault_protocol::broker::Mode,
    ) -> Result<catalog::Resource, Error> {
        match catalog::read_approved_resource(&self.connection, &self.key, resource, recipient) {
            Ok((entry, catalog::RouteAuthority::Shared { owner, mode }))
                if owner == issuer && mode == expected_mode =>
            {
                Ok(entry)
            }
            Err(Error::MissingResource) => self.resource(resource, owner),
            Ok(_) => Err(Error::ApprovalMismatch),
            Err(error) => Err(error),
        }
    }

    /// Remove only a route issued by the verified owner. The recipient's
    /// standing grant and enrollment remain available for unrelated routes.
    pub fn remove_share_authorized(
        &mut self,
        authority: &Coordinator,
        removal: ShareRemoval,
        owner: ExecutionIdentity,
        proof: DurableAssertion,
    ) -> Result<(), Error> {
        authority
            .require_share_removal(removal, owner)
            .map_err(Error::Authority)?;
        let scope = removal.scope();
        if removal.hosted()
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
        let (_, receiving) = read(&tx, &self.key, scope.recipient.record_id)?;
        if receiving.record.recipient != scope.recipient || receiving.revoked {
            return Err(Error::ApprovalMismatch);
        }
        match catalog::read_approved_resource(
            &tx,
            &self.key,
            scope.resource,
            scope.recipient.record_id,
        ) {
            Ok((_, catalog::RouteAuthority::Shared { owner, mode }))
                if owner == scope.owner.principal && mode == scope.mode =>
            {
                tx.execute(
                    "DELETE FROM approval_resources WHERE resource=?1 AND credential=?2",
                    params![
                        scope.resource.0.as_slice(),
                        scope.recipient.record_id.as_slice()
                    ],
                )?;
            }
            Err(Error::MissingResource) => {}
            Ok(_) => return Err(Error::ApprovalMismatch),
            Err(error) => return Err(error),
        }
        authority
            .commit_share_removal(removal, owner, || tx.commit())
            .map_err(|error| match error {
                PublishError::Authority(error) => Error::Authority(error),
                PublishError::Storage(error) => Error::DurabilityUnknown(error),
            })
    }
}

pub(super) fn require_accepted(
    connection: &Connection,
    key: &LedgerKey,
    recipient: RecipientIdentity,
    challenge: [u8; 32],
) -> Result<(), Error> {
    let (_, state) = read(connection, key, recipient.record_id)?;
    if state.revoked {
        return Err(Error::Revoked);
    }
    if state.record.recipient != recipient || state.last_challenge != Some(challenge) {
        return Err(Error::ApprovalMismatch);
    }
    Ok(())
}
