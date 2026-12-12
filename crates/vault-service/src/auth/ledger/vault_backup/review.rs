//! Bind explicit recovery reconciliation to one backup checkpoint.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use vault_core::policy::PrincipalId;
use vault_protocol::{ResourceId, SessionId, VaultId};
use zeroize::Zeroizing;

use super::Checkpoint;
use crate::auth::ledger::{
    Error, LedgerKey, catalog, hosted_shares, read,
    record::{MARKER, seal_row},
};

const MAX_REMOVALS: usize = 4096;
const DOMAIN: &[u8] = b"Mexasafe restore share review v1";
pub(super) const STAMP_BYTES: usize = 64;
const ACTIVATION_RECORDED: u8 = 1;

pub(in crate::auth::ledger) struct RestoreState {
    pub stamp: [u8; STAMP_BYTES],
    pub servers: Option<[u8; 32]>,
    pub activation_recorded: bool,
}

impl RestoreState {
    pub(in crate::auth::ledger) fn store(
        &self,
        tx: &Connection,
        key: &LedgerKey,
    ) -> Result<(), Error> {
        let mut marker = Zeroizing::new(MARKER.to_vec());
        marker.extend(self.stamp);
        if let Some(servers) = self.servers {
            marker.extend(servers);
        }
        if self.activation_recorded {
            marker.push(ACTIVATION_RECORDED);
        }
        let proof = seal_row(key, [0; 16], 0, marker)?;
        if tx.execute("UPDATE context SET proof=?1 WHERE id=1", [proof])? != 1 {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

/// The authorized recovery operator reconciles later removals against the
/// independently retained checkpoint before service staging.
pub struct RestoreReview {
    checkpoint: Checkpoint,
    removals: BTreeSet<(PrincipalId, ResourceId)>,
    hosted_removals: BTreeSet<(PrincipalId, ResourceId)>,
}

impl RestoreReview {
    pub fn new(checkpoint: Checkpoint) -> Self {
        Self {
            checkpoint,
            removals: BTreeSet::new(),
            hosted_removals: BTreeSet::new(),
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn add_removed_share(&mut self, recipient: PrincipalId, resource: ResourceId) -> bool {
        recipient.0 != [0; 16]
            && resource.0 != [0; 16]
            && self.removals.len() < MAX_REMOVALS
            && self.removals.insert((recipient, resource))
    }

    pub fn add_removed_hosted_share(
        &mut self,
        recipient: PrincipalId,
        resource: ResourceId,
    ) -> bool {
        recipient.0 != [0; 16]
            && resource.0 != [0; 16]
            && self.hosted_removals.len() < MAX_REMOVALS
            && self.hosted_removals.insert((recipient, resource))
    }

    pub(in crate::auth::ledger) fn stamp(&self, vault: VaultId) -> [u8; STAMP_BYTES] {
        let mut hash = Sha256::new();
        let hosted = !self.hosted_removals.is_empty();
        hash.update(if hosted {
            b"Mexasafe restore share review v2".as_slice()
        } else {
            DOMAIN
        });
        hash.update(vault.0);
        hash.update(self.checkpoint.0);
        if hosted {
            hash.update((self.removals.len() as u32).to_le_bytes());
            hash.update((self.hosted_removals.len() as u32).to_le_bytes());
        }
        for (recipient, resource) in &self.removals {
            hash.update(recipient.0);
            hash.update(resource.0);
        }
        for (recipient, resource) in &self.hosted_removals {
            hash.update(recipient.0);
            hash.update(resource.0);
        }
        let mut stamp = [0; STAMP_BYTES];
        stamp[..32].copy_from_slice(&self.checkpoint.0);
        stamp[32..].copy_from_slice(&hash.finalize());
        stamp
    }

    /// Apply the reviewed removals to every matching historical receiving
    /// credential in the snapshot. A capped route is always a share,
    /// including older records that did not track its issuer.
    pub(in crate::auth::ledger) fn reconcile(
        &self,
        tx: &Connection,
        key: &LedgerKey,
    ) -> Result<(), Error> {
        let mut select = tx.prepare(
            "SELECT credential FROM approval_resources
             WHERE resource=?1 AND credential>?2 ORDER BY credential LIMIT 1",
        )?;
        for &(recipient, resource) in &self.removals {
            let mut previous: Option<[u8; 16]> = None;
            loop {
                let after = previous.as_ref().map_or(&[][..], |id| id.as_slice());
                let credential = select
                    .query_row(params![resource.0.as_slice(), after], |row| {
                        row.get::<_, [u8; 16]>(0)
                    })
                    .optional()?;
                let Some(credential) = credential else { break };
                previous = Some(credential);
                let (_, state) = read(tx, key, credential)?;
                if state.record.recipient.principal != recipient {
                    continue;
                }
                let (_, route) = catalog::read_approved_resource(tx, key, resource, credential)?;
                if matches!(
                    route,
                    catalog::RouteAuthority::LegacyShare(_)
                        | catalog::RouteAuthority::Shared { .. }
                ) {
                    tx.execute(
                        "DELETE FROM approval_resources WHERE resource=?1 AND credential=?2",
                        params![resource.0.as_slice(), credential.as_slice()],
                    )?;
                }
            }
        }
        for &(recipient, resource) in &self.hosted_removals {
            hosted_shares::stage_denial(
                tx,
                key,
                recipient,
                resource,
                PrincipalId([0; 16]),
                SessionId([0; 16]),
            )?;
        }
        RestoreState {
            stamp: self.stamp(key.vault),
            servers: None,
            activation_recorded: false,
        }
        .store(tx, key)
    }
}

pub(in crate::auth::ledger) fn decode_marker(marker: &[u8]) -> Result<Option<RestoreState>, Error> {
    match marker.strip_prefix(MARKER) {
        Some([]) => Ok(None),
        Some(bytes) => {
            let (stamp, remaining) = bytes.split_first_chunk().ok_or(Error::Authentication)?;
            let (remaining, activation_recorded) = match remaining.len() {
                0 | 32 => (remaining, false),
                1 | 33 => (
                    remaining
                        .strip_suffix(&[ACTIVATION_RECORDED])
                        .ok_or(Error::Authentication)?,
                    true,
                ),
                _ => return Err(Error::Authentication),
            };
            let servers = if remaining.is_empty() {
                None
            } else {
                Some(remaining.try_into().map_err(|_| Error::Authentication)?)
            };
            Ok(Some(RestoreState {
                stamp: *stamp,
                servers,
                activation_recorded,
            }))
        }
        None => Err(Error::Authentication),
    }
}
