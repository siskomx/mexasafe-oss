//! Continued connection evidence from a qualified device-association adapter.

use std::collections::BTreeMap;
pub mod ctaphid;

#[cfg(any(windows, test))]
mod ctap_assertion;

use vault_core::storage::envelope::{RecipientIdentity, RecipientKind};
use vault_protocol::{SessionId, VaultId};

use crate::{
    coordinator::{self, Coordinator},
    sessions::{PresenceProfile, RevokeReason},
};

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows;

#[cfg(any(windows, test))]
pub(super) fn verify_association_proof(
    enrollment: &super::ledger::CurrentEnrollment,
    challenge: [u8; 32],
    request: &super::AssertionRequest,
    capture: super::verify::SignedResponse<'_>,
    mode: DeviceAssociation,
) -> Result<RecipientIdentity, super::verify::Error> {
    let credential = &enrollment.credential;
    match mode {
        DeviceAssociation::BuiltInVerification => {
            credential.verify_signature(challenge, enrollment.counter, request, capture)?;
        }
        DeviceAssociation::Touch => {
            credential.verify_device_touch_signature(
                challenge,
                enrollment.counter,
                request,
                capture,
            )?;
        }
    }
    Ok(credential.recipient())
}

/// Proof required for association to an exact watched FIDO device.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum DeviceAssociation {
    #[default]
    BuiltInVerification,
    Touch,
}

pub struct Observation {
    pub session: SessionId,
    pub recipient: RecipientIdentity,
    pub profile: PresenceProfile,
    pub valid_until: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Connection {
    recipient: RecipientIdentity,
    generation: u64,
}

struct Watch {
    connection: Connection,
    valid_until: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidConfiguration,
    Capacity,
    WrongCredential,
    UnsupportedProfile,
    ConnectionEnded,
    Authority(coordinator::Error),
}

pub struct Monitor {
    capacity: usize,
    lease_ms: u64,
    generation: u64,
    watches: BTreeMap<(VaultId, [u8; 16]), Watch>,
}

impl Monitor {
    /// Use service policy based on measured device notification and sampling.
    pub fn new(capacity: usize, lease_ms: u64) -> Result<Self, Error> {
        if capacity == 0 || lease_ms == 0 {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            capacity,
            lease_ms,
            generation: 0,
            watches: BTreeMap::new(),
        })
    }

    /// Called only after the adapter reliably associates the exact enrolled
    /// credential with a connected, monitored device instance.
    pub fn register(
        &mut self,
        authority: &Coordinator,
        recipient: RecipientIdentity,
    ) -> Result<Connection, Error> {
        if recipient.kind != RecipientKind::Credential {
            return Err(Error::WrongCredential);
        }
        let key = index(recipient);
        if self.watches.contains_key(&key) {
            self.end(authority, key, RevokeReason::PresenceFailed)?;
        }
        if self.watches.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        self.generation = self.generation.checked_add(1).ok_or(Error::Capacity)?;
        let connection = Connection {
            recipient,
            generation: self.generation,
        };
        self.watches.insert(
            key,
            Watch {
                connection,
                valid_until: authority.now().saturating_add(self.lease_ms),
            },
        );
        Ok(connection)
    }

    /// Report a new sample for the same uninterrupted connection. A stale
    /// sample cannot revive a lease or update a newer connection.
    pub fn confirmed(
        &mut self,
        authority: &Coordinator,
        connection: Connection,
    ) -> Result<(), Error> {
        let key = index(connection.recipient);
        let watch = self
            .watches
            .get(&key)
            .filter(|watch| watch.connection == connection)
            .ok_or(Error::ConnectionEnded)?;
        let now = authority.now();
        if now >= watch.valid_until {
            self.end(authority, key, RevokeReason::PresenceFailed)?;
            return Err(Error::ConnectionEnded);
        }
        let valid_until = now.saturating_add(self.lease_ms);
        authority
            .refresh_connection_presence(key.0, key.1, valid_until)
            .map_err(Error::Authority)?;
        self.watches
            .get_mut(&key)
            .ok_or(Error::ConnectionEnded)?
            .valid_until = valid_until;
        Ok(())
    }

    pub fn removed(
        &mut self,
        authority: &Coordinator,
        connection: Connection,
    ) -> Result<(), Error> {
        self.end_connection(authority, connection, RevokeReason::KeyRemoved)
    }

    pub fn failed(&mut self, authority: &Coordinator, connection: Connection) -> Result<(), Error> {
        self.end_connection(authority, connection, RevokeReason::PresenceFailed)
    }

    fn end_connection(
        &mut self,
        authority: &Coordinator,
        connection: Connection,
        reason: RevokeReason,
    ) -> Result<(), Error> {
        let key = index(connection.recipient);
        if self
            .watches
            .get(&key)
            .is_some_and(|watch| watch.connection == connection)
        {
            self.end(authority, key, reason)?;
        }
        Ok(())
    }

    pub fn expire(&mut self, authority: &Coordinator) -> Result<(), Error> {
        let now = authority.now();
        let expired: Vec<_> = self
            .watches
            .iter()
            .filter(|(_, watch)| watch.valid_until <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.end(authority, key, RevokeReason::PresenceFailed)?;
        }
        Ok(())
    }

    pub fn observe(
        &mut self,
        authority: &Coordinator,
        session: SessionId,
        recipient: RecipientIdentity,
        profile: PresenceProfile,
    ) -> Result<Observation, Error> {
        if profile != PresenceProfile::ConnectionMonitored {
            return Err(Error::UnsupportedProfile);
        }
        self.expire(authority)?;
        let watch = self
            .watches
            .get(&index(recipient))
            .filter(|watch| watch.connection.recipient == recipient)
            .ok_or(Error::ConnectionEnded)?;
        Ok(Observation {
            session,
            recipient,
            profile,
            valid_until: watch.valid_until,
        })
    }

    #[cfg(windows)]
    pub(crate) fn monitors(
        &self,
        vault: VaultId,
        credential: [u8; 16],
        principal: vault_core::policy::PrincipalId,
        now: u64,
    ) -> bool {
        self.watches.get(&(vault, credential)).is_some_and(|watch| {
            watch.connection.recipient.principal == principal && now < watch.valid_until
        })
    }

    fn end(
        &mut self,
        authority: &Coordinator,
        key: (VaultId, [u8; 16]),
        reason: RevokeReason,
    ) -> Result<(), Error> {
        authority
            .revoke_for_credential(key.0, key.1, reason)
            .map_err(Error::Authority)?;
        self.watches.remove(&key);
        Ok(())
    }
}

fn index(recipient: RecipientIdentity) -> (VaultId, [u8; 16]) {
    (recipient.vault, recipient.record_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, AuthenticationEvidence, DocumentTarget},
        sessions::ExecutionIdentity,
    };
    use std::time::Duration;
    use vault_core::policy::{Grant, PrincipalId};
    use vault_protocol::{Operation, ProfileId, ResourceId};

    pub(super) fn fixture() -> (Coordinator, RecipientIdentity, ApprovalIntent) {
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            kind: RecipientKind::Credential,
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
        };
        let execution = ExecutionIdentity {
            principal: recipient.principal,
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            profile: ProfileId([8; 16]),
        };
        let resources = vec![ResourceId([9; 16])];
        let operations = vec![Operation::View];
        let authority = Coordinator::new(
            [10; 8],
            4,
            vec![Grant {
                principal: execution.principal,
                vault: recipient.vault,
                resources: resources.clone(),
                operations: operations.clone(),
            }],
        );
        let intent = ApprovalIntent {
            execution,
            vault: recipient.vault,
            resources,
            operations,
            credential: recipient.record_id,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        (authority, recipient, intent)
    }

    #[test]
    fn removal_targets_the_enrolled_credential_and_cannot_be_reversed_by_old_samples() {
        let (authority, recipient, intent) = fixture();
        let mut monitor = Monitor::new(2, 60_000).unwrap();
        let old = monitor.register(&authority, recipient).unwrap();
        let pending = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        let observer = authority.watch_approval(pending, intent.execution).unwrap();
        let active = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        let observation = monitor
            .observe(
                &authority,
                active.session,
                recipient,
                intent.presence_profile,
            )
            .unwrap();
        let evidence = AuthenticationEvidence {
            challenge: active.challenge,
            execution: intent.execution,
            credential: recipient.record_id,
            presence_profile: observation.profile,
            presence_valid_until: observation.valid_until,
        };
        authority.activate(active.session, evidence).unwrap();
        monitor.confirmed(&authority, old).unwrap();
        let target = DocumentTarget {
            session: active.session,
            vault: recipient.vault,
            resource: intent.resources[0],
        };
        assert!(authority.authorize_view(intent.execution, target).is_ok());
        let different = ApprovalIntent {
            credential: [11; 16],
            ..intent.clone()
        };
        let unrelated = authority
            .begin_authentication(u64::MAX, different.clone())
            .unwrap();

        monitor.removed(&authority, old).unwrap();
        assert_eq!(
            observer.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::KeyRemoved)
        );
        assert!(authority.authorize_view(intent.execution, target).is_err());
        assert!(
            authority
                .validate_worker_attachment(unrelated.session, different.execution)
                .is_ok()
        );
        let new = monitor.register(&authority, recipient).unwrap();
        assert_ne!(old, new);
        assert_eq!(
            monitor.confirmed(&authority, old),
            Err(Error::ConnectionEnded)
        );
        monitor.removed(&authority, old).unwrap();
        assert!(monitor.confirmed(&authority, new).is_ok());
        assert!(authority.authorize_view(intent.execution, target).is_err());
    }

    #[test]
    fn presence_never_downgrades_a_profile_or_recovers_an_expired_lease() {
        let (authority, recipient, intent) = fixture();
        let mut monitor = Monitor::new(1, 60_000).unwrap();
        let watch = monitor.register(&authority, recipient).unwrap();
        let attempt = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        assert!(matches!(
            monitor.observe(
                &authority,
                attempt.session,
                recipient,
                PresenceProfile::CryptographicallyMonitored
            ),
            Err(Error::UnsupportedProfile)
        ));
        let copied = RecipientIdentity {
            key_id: [12; 16],
            ..recipient
        };
        assert!(matches!(
            monitor.observe(&authority, attempt.session, copied, intent.presence_profile),
            Err(Error::ConnectionEnded)
        ));
        monitor
            .watches
            .get_mut(&index(recipient))
            .unwrap()
            .valid_until = authority.now();
        assert_eq!(
            monitor.confirmed(&authority, watch),
            Err(Error::ConnectionEnded)
        );
        assert_eq!(
            authority.pending_cleanup().unwrap(),
            vec![(attempt.session, RevokeReason::PresenceFailed)]
        );
    }
}
