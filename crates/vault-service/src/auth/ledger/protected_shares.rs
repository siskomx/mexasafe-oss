//! Authenticated decisions for explicitly granted protected files.

#[cfg(windows)]
use rusqlite::TransactionBehavior;
use rusqlite::{Connection, OptionalExtension, params};
use vault_core::{
    policy::PrincipalId,
    storage::envelope::{RecipientIdentity, RecipientKind},
};
use vault_protocol::{ResourceId, VaultId, broker::Mode};
use zeroize::Zeroizing;

use super::{
    Error, Ledger, LedgerKey,
    record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
};

const HEADER: [u8; 8] = *b"MXHSG\x01\0\0";
const BINDING_BYTES: usize = 16 + 16 + 16 + 32;
const BODY_BYTES: usize = BINDING_BYTES + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProtectedShareDecision {
    Offered,
    Accepted,
    Revoked,
}

#[cfg(windows)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ProtectedShareAcceptance {
    Accepted,
    Revoked,
}

impl Ledger {
    pub(crate) fn protected_hosted_grant(
        &self,
        recipient: RecipientIdentity,
        resource: ResourceId,
        owner: PrincipalId,
        route: [u8; 32],
        mode: Mode,
    ) -> Result<Option<ProtectedShareDecision>, Error> {
        decision(
            &self.connection,
            &self.key,
            recipient,
            resource,
            owner,
            route,
            mode,
        )
    }

    #[cfg(windows)]
    pub(crate) fn change_protected_share_authorized(
        &mut self,
        authority: &super::Coordinator,
        removal: crate::coordinator::ShareRemoval,
        execution: super::ExecutionIdentity,
        proof: super::DurableAssertion,
        route: [u8; 32],
    ) -> Result<(), Error> {
        use crate::coordinator::ShareChange;

        authority
            .require_share_removal(removal, execution)
            .map_err(Error::Authority)?;
        let scope = removal.scope();
        if proof.challenge() != removal.challenge()
            || proof.recipient() != scope.owner
            || scope.owner.vault != self.key.vault
            || route == [0; 32]
        {
            return Err(Error::ApprovalMismatch);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::sharing::require_accepted(&tx, &self.key, scope.owner, removal.challenge())?;
        let (_, receiving) = super::read(&tx, &self.key, scope.recipient.record_id)?;
        if receiving.revoked || receiving.record.recipient != scope.recipient {
            return Err(Error::ApprovalMismatch);
        }
        let previous = decision(
            &tx,
            &self.key,
            scope.recipient,
            scope.resource,
            scope.owner.principal,
            route,
            scope.mode,
        )?;
        let next = match (removal.change(), previous) {
            (ShareChange::OfferProtected, _) => ProtectedShareDecision::Offered,
            (ShareChange::RevokeProtected, Some(_)) => ProtectedShareDecision::Revoked,
            _ => return Err(Error::ApprovalMismatch),
        };
        if previous != Some(next) {
            stage_decision(
                &tx,
                &self.key,
                scope.recipient,
                scope.resource,
                scope.owner.principal,
                route,
                (scope.mode, next),
            )?;
            if next == ProtectedShareDecision::Revoked {
                super::database_audit::record_hosted_share_change(
                    &tx,
                    &self.key,
                    removal.session(),
                    scope,
                    true,
                )?;
            } else {
                super::database_audit::record_protected_share_offer(
                    &tx,
                    &self.key,
                    removal.session(),
                    scope,
                )?;
            }
        }
        authority
            .commit_share_removal(removal, execution, || tx.commit())
            .map_err(|error| match error {
                super::PublishError::Authority(error) => Error::Authority(error),
                super::PublishError::Storage(error) => Error::DurabilityUnknown(error),
            })
    }

    #[cfg(windows)]
    pub(crate) fn accept_protected_hosted_grant(
        &mut self,
        recipient: RecipientIdentity,
        resource: ResourceId,
        owner: PrincipalId,
        route: [u8; 32],
        mode: Mode,
    ) -> Result<ProtectedShareAcceptance, Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, enrollment) = super::read(&tx, &self.key, recipient.record_id)?;
        if enrollment.revoked || enrollment.record.recipient != recipient {
            return Err(Error::ApprovalMismatch);
        }
        match decision(&tx, &self.key, recipient, resource, owner, route, mode)? {
            Some(ProtectedShareDecision::Accepted) => {}
            Some(ProtectedShareDecision::Offered) => {
                stage_decision(
                    &tx,
                    &self.key,
                    recipient,
                    resource,
                    owner,
                    route,
                    (mode, ProtectedShareDecision::Accepted),
                )?;
            }
            Some(ProtectedShareDecision::Revoked) => return Ok(ProtectedShareAcceptance::Revoked),
            None => return Err(Error::ApprovalMismatch),
        }
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(ProtectedShareAcceptance::Accepted)
    }
}

fn decision(
    connection: &Connection,
    key: &LedgerKey,
    recipient: RecipientIdentity,
    resource: ResourceId,
    owner: PrincipalId,
    route: [u8; 32],
    mode: Mode,
) -> Result<Option<ProtectedShareDecision>, Error> {
    if recipient.vault != key.vault
        || recipient.kind != RecipientKind::Credential
        || [
            recipient.record_id,
            recipient.key_id,
            recipient.principal.0,
            owner.0,
            resource.0,
        ]
        .contains(&[0; 16])
        || route == [0; 32]
    {
        return Err(Error::ApprovalMismatch);
    }
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?3) FROM hosted_share_denials WHERE recipient=?1 AND resource=?2",
            params![
                recipient.principal.0,
                resource.0,
                (BODY_BYTES + SEALED_RECORD_OVERHEAD + 1) as i64
            ],
            |row| row.get(0),
        )
        .optional()?;
    let Some(body) = body else { return Ok(None) };
    if body.len() != BODY_BYTES + SEALED_RECORD_OVERHEAD {
        return Err(Error::InvalidRecord);
    }
    let plain = open_payload(
        key,
        HEADER,
        &context(recipient.vault, recipient.principal, resource),
        &body,
    )?;
    let (bound, state) = plain.split_at(BINDING_BYTES);
    let held_mode = match state[0] {
        1 => Mode::View,
        2 => Mode::Edit,
        _ => return Err(Error::InvalidRecord),
    };
    let decision = match state[1] {
        1 => ProtectedShareDecision::Offered,
        2 => ProtectedShareDecision::Accepted,
        3 => ProtectedShareDecision::Revoked,
        _ => return Err(Error::InvalidRecord),
    };
    if bound[..16] != owner.0
        || bound[16..32] != recipient.record_id
        || bound[32..48] != recipient.key_id
        || bound[48..BINDING_BYTES] != route
        || held_mode != mode
    {
        return Ok(None);
    }
    Ok(Some(decision))
}

#[cfg(any(windows, test))]
fn stage_decision(
    connection: &Connection,
    key: &LedgerKey,
    recipient: RecipientIdentity,
    resource: ResourceId,
    owner: PrincipalId,
    route: [u8; 32],
    (mode, decision): (Mode, ProtectedShareDecision),
) -> Result<(), Error> {
    let mut plain = Zeroizing::new(Vec::with_capacity(BODY_BYTES));
    plain.extend(owner.0);
    plain.extend(recipient.record_id);
    plain.extend(recipient.key_id);
    plain.extend(route);
    plain.push(match mode {
        Mode::View => 1,
        Mode::Edit => 2,
    });
    plain.push(match decision {
        ProtectedShareDecision::Offered => 1,
        ProtectedShareDecision::Accepted => 2,
        ProtectedShareDecision::Revoked => 3,
    });
    let row = seal_payload(
        key,
        HEADER,
        &context(recipient.vault, recipient.principal, resource),
        plain,
    )?;
    connection.execute(
        "INSERT INTO hosted_share_denials VALUES(?1,?2,?3)
         ON CONFLICT(recipient,resource) DO UPDATE SET body=excluded.body",
        params![recipient.principal.0, resource.0, row],
    )?;
    Ok(())
}

fn context(vault: VaultId, recipient: PrincipalId, resource: ResourceId) -> [u8; 56] {
    let mut bytes = [0; 56];
    bytes[..8].copy_from_slice(&HEADER);
    bytes[8..24].copy_from_slice(&vault.0);
    bytes[24..40].copy_from_slice(&recipient.0);
    bytes[40..].copy_from_slice(&resource.0);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ledger::hosted_shares;
    use rusqlite::Connection;
    use zeroize::Zeroizing;

    #[test]
    fn protected_share_decisions_bind_file_route_recipient_generation_and_mode() {
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Credential,
        };
        let ledger = Ledger {
            connection: Connection::open_in_memory().unwrap(),
            key: LedgerKey::from_protected_storage(recipient.vault, Zeroizing::new([5; 32])),
        };
        ledger
            .connection
            .execute_batch(hosted_shares::SCHEMA)
            .unwrap();
        let owner = PrincipalId([6; 16]);
        let file = ResourceId([7; 16]);
        let route = [8; 32];
        let lookup = |recipient, route, mode| {
            ledger.protected_hosted_grant(recipient, file, owner, route, mode)
        };
        assert_eq!(lookup(recipient, route, Mode::View).unwrap(), None);
        for decision in [
            ProtectedShareDecision::Offered,
            ProtectedShareDecision::Accepted,
            ProtectedShareDecision::Revoked,
        ] {
            stage_decision(
                &ledger.connection,
                &ledger.key,
                recipient,
                file,
                owner,
                route,
                (Mode::View, decision),
            )
            .unwrap();
            assert_eq!(
                lookup(recipient, route, Mode::View).unwrap(),
                Some(decision)
            );
            assert_eq!(
                lookup(
                    RecipientIdentity {
                        key_id: [9; 16],
                        ..recipient
                    },
                    route,
                    Mode::View
                )
                .unwrap(),
                None
            );
            assert_eq!(lookup(recipient, [10; 32], Mode::View).unwrap(), None);
            assert_eq!(lookup(recipient, route, Mode::Edit).unwrap(), None);
            assert!(
                ledger
                    .hosted_view_allowed(recipient.principal, file)
                    .is_err()
            );
        }
        ledger
            .connection
            .execute(
                "UPDATE hosted_share_denials SET body = zeroblob(length(body))",
                [],
            )
            .unwrap();
        assert!(lookup(recipient, route, Mode::View).is_err());
    }
}
