//! Resolve a verified account to its configured shared-vault enrollment.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    time::Instant,
};

use vault_core::{
    policy::PrincipalId,
    storage::envelope::{RecipientIdentity, RecipientKind},
};
use vault_protocol::{
    ProfileId, ResourceId, VaultId,
    broker::Mode,
    sharing::{account, document},
};

#[cfg(any(windows, test))]
use vault_protocol::sharing::{
    protected_folder_evidence::{MountPins, PROTECTED_SHARE_PROFILE},
    reader_evidence::ReaderPins,
};

#[cfg(windows)]
pub(super) struct KerberosAccount {
    pub(super) sid: String,
    pub(super) native_token: std::os::windows::io::OwnedHandle,
}

use super::{Connection, ExchangeError, IO_TIMEOUT, ReceivedRecipientAssertion, SharedBrokerTrust};
use crate::auth::ledger::{Ledger, PendingSharedAssertion};

#[derive(Default)]
pub struct SharedRecipientDirectory {
    recipients: BTreeMap<String, BTreeMap<VaultId, Recipient>>,
    broker_pins: BTreeMap<(VaultId, [u8; 16], ProfileId), SharedBrokerTrust>,
    broker_profiles: BTreeMap<ProfileId, BrokerProfile>,
    #[cfg(any(windows, test))]
    reader_pins: BTreeMap<(VaultId, [u8; 16], ProfileId), ReaderPins>,
    #[cfg(any(windows, test))]
    mount_pins: BTreeMap<(VaultId, [u8; 16], ResourceId), MountPins>,
}

struct BrokerProfile {
    resources: BTreeSet<(VaultId, ResourceId)>,
    allow_edit: bool,
}

#[derive(Clone, Copy)]
struct Recipient {
    principal: PrincipalId,
    enrollment: [u8; 16],
    initial_generation: Option<[u8; 16]>,
}

impl SharedRecipientDirectory {
    /// Accept inputs from protected host policy. The allowlist selects exact
    /// SID and vault pairs from the configured users and enrollments.
    pub fn from_policy(
        accounts: &BTreeMap<String, PrincipalId>,
        enrollments: &BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
        allowlist: impl IntoIterator<Item = (String, VaultId)>,
    ) -> Option<Self> {
        let mut directory = Self::default();
        let mut selected_enrollments = BTreeSet::new();
        for (sid, vault) in allowlist {
            let principal = *accounts.get(&sid)?;
            let enrollment = *enrollments.get(&(principal, vault))?;
            if !selected_enrollments.insert((vault, enrollment))
                || directory
                    .recipients
                    .entry(sid)
                    .or_default()
                    .insert(
                        vault,
                        Recipient {
                            principal,
                            enrollment,
                            initial_generation: None,
                        },
                    )
                    .is_some()
            {
                return None;
            }
        }
        Some(directory)
    }

    #[cfg(windows)]
    pub(crate) fn allows_enrollment(
        &self,
        vault: VaultId,
        principal: PrincipalId,
        enrollment: [u8; 16],
    ) -> bool {
        self.recipients.values().any(|vaults| {
            vaults.get(&vault).is_some_and(|account| {
                account.principal == principal && account.enrollment == enrollment
            })
        })
    }

    pub fn is_empty(&self) -> bool {
        self.recipients.is_empty()
    }

    #[cfg(any(windows, test))]
    pub(crate) fn authorize_initial_enrollment(
        &mut self,
        sid: &str,
        vault: VaultId,
        generation: [u8; 16],
    ) -> Option<()> {
        let recipient = self.recipients.get_mut(sid)?.get_mut(&vault)?;
        if generation == [0; 16] || recipient.initial_generation.is_some() {
            return None;
        }
        recipient.initial_generation = Some(generation);
        Some(())
    }

    /// Add a protected host pin for an allowlisted account, exact
    /// enrollment, and app profile. An existing pin cannot be overwritten.
    pub fn pin_broker(
        &mut self,
        account_sid: &str,
        trust: SharedBrokerTrust,
        resources: &BTreeSet<(VaultId, ResourceId)>,
        allow_edit: bool,
    ) -> Option<()> {
        let identity = trust.recipient;
        let enrolled = self.recipients.get(account_sid)?.get(&identity.vault)?;
        if identity.kind != RecipientKind::Credential
            || identity.principal != enrolled.principal
            || identity.record_id != enrolled.enrollment
            || identity.key_id == [0; 16]
            || enrolled
                .initial_generation
                .is_some_and(|generation| generation != identity.key_id)
            || trust.profile.0 == [0; 16]
            || !resources.iter().any(|&(vault, _)| vault == identity.vault)
        {
            return None;
        }
        let slot = (identity.vault, identity.record_id, trust.profile);
        let std::collections::btree_map::Entry::Vacant(entry) = self.broker_pins.entry(slot) else {
            return None;
        };
        let policy = self
            .broker_profiles
            .entry(trust.profile)
            .or_insert_with(|| BrokerProfile {
                resources: resources.clone(),
                allow_edit,
            });
        if policy.resources != *resources || policy.allow_edit != allow_edit {
            return None;
        }
        entry.insert(trust);
        Some(())
    }

    pub(crate) fn broker_trust(
        &self,
        recipient: RecipientIdentity,
        scope: document::Open,
    ) -> Option<&SharedBrokerTrust> {
        let profile = self.broker_profiles.get(&scope.profile)?;
        if recipient.vault != scope.vault
            || !profile.resources.contains(&(scope.vault, scope.resource))
            || (scope.mode == Mode::Edit && !profile.allow_edit)
        {
            return None;
        }
        self.broker_pins
            .get(&(recipient.vault, recipient.record_id, scope.profile))
            .filter(|entry| entry.recipient == recipient)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn pin_reader(
        &mut self,
        account_sid: &str,
        vault: VaultId,
        profile: ProfileId,
        pins: ReaderPins,
    ) -> Option<()> {
        let enrolled = self.recipients.get(account_sid)?.get(&vault)?;
        let slot = (vault, enrolled.enrollment, profile);
        let trust = self.broker_pins.get(&slot)?;
        if profile == PROTECTED_SHARE_PROFILE
            || !pins.is_valid()
            || trust.recipient.principal != enrolled.principal
        {
            return None;
        }
        let std::collections::btree_map::Entry::Vacant(entry) = self.reader_pins.entry(slot) else {
            return None;
        };
        entry.insert(pins);
        Some(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn pin_protected_mount(
        &mut self,
        account_sid: &str,
        vault: VaultId,
        resource: ResourceId,
        pins: MountPins,
    ) -> Option<()> {
        let enrolled = self.recipients.get(account_sid)?.get(&vault)?;
        let scope = document::Open {
            vault,
            resource,
            profile: PROTECTED_SHARE_PROFILE,
            mode: Mode::View,
        };
        let trust = self
            .broker_pins
            .get(&(vault, enrolled.enrollment, scope.profile))?;
        self.broker_trust(trust.recipient, scope)?;
        if !pins.is_valid() || trust.recipient.principal != enrolled.principal {
            return None;
        }
        let slot = (vault, enrolled.enrollment, resource);
        let std::collections::btree_map::Entry::Vacant(entry) = self.mount_pins.entry(slot) else {
            return None;
        };
        entry.insert(pins);
        Some(())
    }

    #[cfg(any(windows, test))]
    pub(super) fn endpoint_pins(
        &self,
        recipient: RecipientIdentity,
        scope: document::Open,
    ) -> Option<super::EndpointPins> {
        self.broker_trust(recipient, scope)?;
        if scope.profile == PROTECTED_SHARE_PROFILE {
            return self
                .mount_pins
                .get(&(scope.vault, recipient.record_id, scope.resource))
                .copied()
                .map(super::EndpointPins::ProtectedFolder);
        }
        self.reader_pins
            .get(&(scope.vault, recipient.record_id, scope.profile))
            .copied()
            .map(super::EndpointPins::Reader)
    }
}

pub struct BoundRecipientConnection {
    pub(super) connection: Connection,
    #[cfg(windows)]
    pub(super) kerberos_account: Option<KerberosAccount>,
    vault: VaultId,
    recipient: Recipient,
}

/// A vault requested over the verified connection. Account verification and
/// the protected recipient directory still decide enrollment eligibility.
pub struct RequestedVaultConnection {
    pub(super) connection: Connection,
    pub(super) vault: VaultId,
    pub(super) purpose: account::VaultPurpose,
}

impl RequestedVaultConnection {
    pub fn bind_recipient(
        self,
        directory: &SharedRecipientDirectory,
        verified_sid: &str,
    ) -> Result<BoundRecipientConnection, ExchangeError> {
        if self.purpose != account::VaultPurpose::Access {
            return Err(ExchangeError::InvalidVaultSelection);
        }
        self.connection
            .bind_recipient(directory, verified_sid, self.vault)
    }
}

impl Connection {
    /// Send a single opaque vault selector after host verification.
    pub fn request_shared_vault(self, vault: VaultId) -> Result<Self, ExchangeError> {
        self.request_vault_for(vault, account::VaultPurpose::Access)
    }

    pub(super) fn request_vault_for(
        mut self,
        vault: VaultId,
        purpose: account::VaultPurpose,
    ) -> Result<Self, ExchangeError> {
        let frame = account::select_vault_for(vault, purpose)
            .map_err(|_| ExchangeError::InvalidVaultSelection)?;
        self.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        self.write_all(&frame)
            .and_then(|()| self.flush())
            .map_err(ExchangeError::Io)?;
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(self)
    }

    /// Read the vault selector on the same connection that will verify the
    /// Windows account. The caller must authenticate that account separately.
    pub fn receive_shared_vault(self) -> Result<RequestedVaultConnection, ExchangeError> {
        let selection = self.receive_vault_request()?;
        if selection.purpose != account::VaultPurpose::Access {
            return Err(ExchangeError::InvalidVaultSelection);
        }
        Ok(selection)
    }

    pub(super) fn receive_vault_request(
        mut self,
    ) -> Result<RequestedVaultConnection, ExchangeError> {
        self.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        let mut frame = [0; account::VAULT_SELECTION_BYTES];
        self.read_exact(&mut frame).map_err(ExchangeError::Io)?;
        let (vault, purpose) = account::decode_vault_request(&frame)
            .map_err(|_| ExchangeError::InvalidVaultSelection)?;
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(RequestedVaultConnection {
            connection: self,
            vault,
            purpose,
        })
    }

    /// Use the SID resolved by a trusted account verifier for this connection.
    /// No account name, principal, or credential selected by the peer is used.
    pub fn bind_recipient(
        self,
        directory: &SharedRecipientDirectory,
        verified_sid: &str,
        vault: VaultId,
    ) -> Result<BoundRecipientConnection, ExchangeError> {
        let recipient = *directory
            .recipients
            .get(verified_sid)
            .and_then(|allowed| allowed.get(&vault))
            .ok_or(ExchangeError::WrongEnrollment)?;
        Ok(BoundRecipientConnection {
            connection: self,
            #[cfg(windows)]
            kerberos_account: None,
            vault,
            recipient,
        })
    }
}

impl BoundRecipientConnection {
    #[cfg(windows)]
    pub(crate) fn vault(&self) -> VaultId {
        self.vault
    }

    #[cfg(windows)]
    pub(crate) fn principal(&self) -> PrincipalId {
        self.recipient.principal
    }

    /// Prepare the registration on this authenticated connection. The host
    /// supplies registration policy and the recipient label for its vault.
    #[cfg(windows)]
    pub(super) fn prepare_initial_enrollment<'a>(
        &self,
        ledger: &Ledger,
        policy: &'a crate::auth::registration::VaultRegistration,
        user_label: &str,
        deadline: Instant,
    ) -> Result<
        crate::auth::windows::attestation::SharedEnrollmentAttempt<'a>,
        crate::auth::windows::attestation::SharedEnrollmentError,
    > {
        use crate::auth::windows::attestation::{SharedEnrollmentAttempt, SharedEnrollmentError};
        let identity = self
            .authorized_initial_identity()
            .ok_or(SharedEnrollmentError::NotAuthorized)?;
        ledger
            .require_vacant_shared_enrollment(self.vault, identity.record_id)
            .map_err(SharedEnrollmentError::Ledger)?;
        SharedEnrollmentAttempt::begin(identity, policy, user_label, deadline)
    }

    #[cfg(windows)]
    pub(super) fn authorized_initial_identity(&self) -> Option<RecipientIdentity> {
        let key_id = self
            .recipient
            .initial_generation
            .filter(|_| self.kerberos_account.is_some())?;
        Some(RecipientIdentity {
            vault: self.vault,
            kind: RecipientKind::Credential,
            principal: self.recipient.principal,
            record_id: self.recipient.enrollment,
            key_id,
        })
    }

    /// Prepare the selected enrollment before moving the pending exchange to
    /// the transport worker. The exchange retains no credential ledger borrow.
    pub fn prepare_challenge(
        self,
        ledger: &Ledger,
        deadline: Instant,
    ) -> Result<PendingRecipientChallenge, ExchangeError> {
        let pending = ledger
            .begin_shared_recipient(
                self.vault,
                self.recipient.principal,
                self.recipient.enrollment,
                deadline,
            )
            .map_err(ExchangeError::Ledger)?;
        Ok(PendingRecipientChallenge {
            connection: self.connection,
            pending,
            #[cfg(windows)]
            kerberos_account: self.kerberos_account,
        })
    }
}

pub struct PendingRecipientChallenge {
    connection: Connection,
    pending: PendingSharedAssertion,
    #[cfg(windows)]
    kerberos_account: Option<KerberosAccount>,
}

impl PendingRecipientChallenge {
    pub fn receive_assertion(self) -> Result<ReceivedRecipientAssertion, ExchangeError> {
        self.connection.receive_recipient_assertion(
            self.pending,
            #[cfg(windows)]
            self.kerberos_account,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharing::EndpointPins;

    #[test]
    fn protected_mount_pins_are_distinct_and_required_for_each_resource() {
        let sid = "S-1-5-21-1-2-3-1001";
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            kind: RecipientKind::Credential,
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
        };
        let mut directory = SharedRecipientDirectory::from_policy(
            &BTreeMap::from([(sid.to_owned(), recipient.principal)]),
            &BTreeMap::from([((recipient.principal, recipient.vault), recipient.record_id)]),
            [(sid.to_owned(), recipient.vault)],
        )
        .unwrap();
        let scope = |id| document::Open {
            vault: recipient.vault,
            resource: ResourceId([id; 16]),
            profile: PROTECTED_SHARE_PROFILE,
            mode: Mode::View,
        };
        let first = scope(5);
        let second = scope(6);
        let unpinned = scope(7);
        let unconfigured = scope(8);
        let key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let pins = MountPins {
            broker_image: [10; 32],
            mount_policy: [11; 32],
        };
        let other_pins = MountPins {
            mount_policy: [12; 32],
            ..pins
        };
        assert!(
            directory
                .pin_protected_mount(sid, first.vault, first.resource, pins)
                .is_none()
        );
        directory
            .pin_broker(
                sid,
                SharedBrokerTrust {
                    recipient,
                    profile: PROTECTED_SHARE_PROFILE,
                    key: *key.verifying_key(),
                },
                &BTreeSet::from(
                    [first, second, unpinned].map(|scope| (scope.vault, scope.resource)),
                ),
                false,
            )
            .unwrap();
        directory
            .pin_protected_mount(sid, first.vault, first.resource, pins)
            .unwrap();
        directory
            .pin_protected_mount(sid, second.vault, second.resource, other_pins)
            .unwrap();
        assert!(
            directory
                .pin_protected_mount(sid, first.vault, first.resource, other_pins)
                .is_none()
        );
        assert!(
            directory
                .pin_protected_mount(sid, unconfigured.vault, unconfigured.resource, pins)
                .is_none()
        );
        assert!(matches!(
            directory.endpoint_pins(recipient, first),
            Some(EndpointPins::ProtectedFolder(actual)) if actual == pins
        ));
        assert!(matches!(
            directory.endpoint_pins(recipient, second),
            Some(EndpointPins::ProtectedFolder(actual)) if actual == other_pins
        ));
        assert!(directory.endpoint_pins(recipient, unpinned).is_none());
        let replaced = RecipientIdentity {
            key_id: [13; 16],
            ..recipient
        };
        assert!(directory.endpoint_pins(replaced, first).is_none());
    }
}
