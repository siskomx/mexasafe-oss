//! Verify a fresh recipient app claim against independently provisioned pins.

use std::time::{Duration, Instant};

use p256::ecdsa::{Signature, signature::Verifier};
use vault_core::storage::envelope::RecipientKind;
use vault_protocol::sharing::{
    document::Open, protected_folder_evidence as mount, reader_evidence as wire,
};

use super::{ExchangeError, SharedBrokerTrust};

#[derive(Clone, Copy)]
pub(crate) enum EndpointPins {
    Reader(wire::ReaderPins),
    ProtectedFolder(mount::MountPins),
}

impl EndpointPins {
    pub(super) fn is_valid(self) -> bool {
        match self {
            Self::Reader(pins) => pins.is_valid(),
            Self::ProtectedFolder(pins) => pins.is_valid(),
        }
    }
}

/// A single host challenge for the broker that already authenticated this
/// selected read. The caller obtains the image pins from protected policy.
pub struct PendingReaderEvidence<'a> {
    trust: &'a SharedBrokerTrust,
    pins: EndpointPins,
    nonce: [u8; 32],
    host_binding: [u8; 32],
    scope: Open,
    issued: Instant,
    deadline: Instant,
}

/// Verified evidence for the pinned deployment, bounded by the original host
/// challenge time. This evidence carries no document lease or collection key.
pub struct VerifiedReaderEvidence(Instant);

impl VerifiedReaderEvidence {
    pub fn expires_at(&self) -> Instant {
        self.0
    }
}

impl<'a> PendingReaderEvidence<'a> {
    pub fn begin(
        trust: &'a SharedBrokerTrust,
        pins: wire::ReaderPins,
        host_binding: [u8; 32],
        scope: Open,
        deadline: Instant,
    ) -> Result<Self, ExchangeError> {
        Self::for_endpoint(
            trust,
            EndpointPins::Reader(pins),
            host_binding,
            scope,
            deadline,
        )
    }

    pub(super) fn for_endpoint(
        trust: &'a SharedBrokerTrust,
        pins: EndpointPins,
        host_binding: [u8; 32],
        scope: Open,
        deadline: Instant,
    ) -> Result<Self, ExchangeError> {
        let issued = Instant::now();
        if deadline <= issued
            || !pins.is_valid()
            || scope.profile != trust.profile
            || scope.vault != trust.recipient.vault
            || trust.recipient.kind != RecipientKind::Credential
            || scope.encode().is_err()
            || host_binding == [0; 32]
        {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| ExchangeError::InvalidBrokerProof)?;
        if nonce == [0; 32] {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        Ok(Self {
            trust,
            pins,
            nonce,
            host_binding,
            scope,
            issued,
            deadline: deadline
                .min(issued + Duration::from_millis(u64::from(wire::MAX_PRESENCE_MS))),
        })
    }

    pub fn challenge(&self) -> [u8; wire::CHALLENGE_BYTES] {
        match self.pins {
            EndpointPins::Reader(_) => {
                wire::encode_challenge(self.nonce).expect("host issued a nonzero nonce")
            }
            EndpointPins::ProtectedFolder(_) => {
                mount::encode_challenge(self.nonce).expect("host issued a nonzero nonce")
            }
        }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn verify(self, frame: &[u8]) -> Result<VerifiedReaderEvidence, ExchangeError> {
        let evidence = self.verify_at(frame, Instant::now())?;
        if Instant::now() >= evidence.expires_at() {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        Ok(evidence)
    }

    fn verify_at(
        self,
        frame: &[u8],
        now: Instant,
    ) -> Result<VerifiedReaderEvidence, ExchangeError> {
        let recipient = self.trust.recipient;
        match self.pins {
            EndpointPins::Reader(pins) => {
                let proof =
                    wire::Proof::decode(frame).map_err(|_| ExchangeError::InvalidBrokerProof)?;
                if proof.claims.pins != pins {
                    return Err(ExchangeError::InvalidBrokerProof);
                }
                let message = wire::signed_message(
                    self.nonce,
                    self.host_binding,
                    self.scope,
                    recipient.principal.0,
                    recipient.record_id,
                    recipient.key_id,
                    proof.claims,
                )
                .map_err(|_| ExchangeError::InvalidBrokerProof)?;
                self.verify_signature(now, proof.claims.presence_ms, &message, &proof.signature)
            }
            EndpointPins::ProtectedFolder(pins) => {
                let proof =
                    mount::Proof::decode(frame).map_err(|_| ExchangeError::InvalidBrokerProof)?;
                if proof.claims.pins != pins {
                    return Err(ExchangeError::InvalidBrokerProof);
                }
                let binding = mount::Binding {
                    nonce: self.nonce,
                    host_channel: self.host_binding,
                    scope: self.scope,
                    principal: recipient.principal.0,
                    credential: recipient.record_id,
                    generation: recipient.key_id,
                };
                let message = mount::signed_message(&binding, proof.claims)
                    .map_err(|_| ExchangeError::InvalidBrokerProof)?;
                self.verify_signature(now, proof.claims.presence_ms, &message, &proof.signature)
            }
        }
    }

    fn verify_signature(
        &self,
        now: Instant,
        presence_ms: u16,
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<VerifiedReaderEvidence, ExchangeError> {
        let expires = self
            .deadline
            .min(self.issued + Duration::from_millis(u64::from(presence_ms)));
        if now >= expires {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let signature =
            Signature::from_slice(signature).map_err(|_| ExchangeError::InvalidBrokerProof)?;
        self.trust
            .key
            .verify(message, &signature)
            .map_err(|_| ExchangeError::InvalidBrokerProof)?;
        Ok(VerifiedReaderEvidence(expires))
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::{SigningKey, signature::Signer};
    use vault_core::{policy::PrincipalId, storage::envelope::RecipientIdentity};
    use vault_protocol::{ProfileId, ResourceId, VaultId, broker::Mode};

    use super::*;

    #[test]
    fn native_mount_proofs_require_the_exact_pinned_boundary() {
        let key = SigningKey::from_slice(&[9; 32]).unwrap();
        let scope = Open {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::Edit,
        };
        let trust = SharedBrokerTrust {
            recipient: RecipientIdentity {
                vault: scope.vault,
                principal: PrincipalId([4; 16]),
                kind: RecipientKind::Credential,
                record_id: [5; 16],
                key_id: [6; 16],
            },
            profile: scope.profile,
            key: *key.verifying_key(),
        };
        let host_binding = [7; 32];
        let pins = mount::MountPins {
            broker_image: [8; 32],
            mount_policy: [9; 32],
        };
        let expected = EndpointPins::ProtectedFolder(pins);
        let pending = |pins| {
            PendingReaderEvidence::for_endpoint(
                &trust,
                pins,
                host_binding,
                scope,
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap()
        };
        let signed = |pending: &PendingReaderEvidence<'_>, pins, host_channel| {
            let recipient = trust.recipient;
            let binding = mount::Binding {
                nonce: pending.nonce,
                host_channel,
                scope,
                principal: recipient.principal.0,
                credential: recipient.record_id,
                generation: recipient.key_id,
            };
            let claims = mount::Claims {
                pins,
                presence_ms: 400,
            };
            let message = mount::signed_message(&binding, claims).unwrap();
            let signature: Signature = key.sign(&message);
            mount::Proof {
                claims,
                signature: signature.to_bytes().into(),
            }
            .encode()
            .unwrap()
        };

        let native = pending(expected);
        let expected_expiry = native.issued + Duration::from_millis(400);
        let frame = signed(&native, pins, host_binding);
        assert!(wire::decode_challenge(&native.challenge()).is_err());
        assert_eq!(
            mount::decode_challenge(&native.challenge()),
            Ok(native.nonce)
        );
        assert_eq!(
            native
                .verify_at(&frame, expected_expiry - Duration::from_millis(1))
                .unwrap()
                .expires_at(),
            expected_expiry
        );

        let native = pending(expected);
        let frame = signed(
            &native,
            mount::MountPins {
                mount_policy: [1; 32],
                ..pins
            },
            host_binding,
        );
        assert!(native.verify(&frame).is_err());

        let native = pending(expected);
        let frame = signed(&native, pins, [1; 32]);
        assert!(native.verify(&frame).is_err());

        let native = pending(expected);
        let frame = signed(&native, pins, host_binding);
        let expired = native.issued + Duration::from_millis(400);
        assert!(native.verify_at(&frame, expired).is_err());

        let reader_pins = wire::ReaderPins {
            broker_image: pins.broker_image,
            reader_image: pins.mount_policy,
            publisher: [10; 32],
        };
        let legacy = pending(EndpointPins::Reader(reader_pins));
        let frame = signed(&legacy, pins, host_binding);
        assert!(legacy.verify(&frame).is_err());

        let native = pending(expected);
        let claims = wire::Claims {
            pins: reader_pins,
            presence_ms: 400,
        };
        let message = wire::signed_message(
            native.nonce,
            host_binding,
            scope,
            trust.recipient.principal.0,
            trust.recipient.record_id,
            trust.recipient.key_id,
            claims,
        )
        .unwrap();
        let signature: Signature = key.sign(&message);
        let frame = wire::Proof {
            claims,
            signature: signature.to_bytes().into(),
        }
        .encode()
        .unwrap();
        assert!(native.verify(&frame).is_err());
    }

    #[test]
    fn proof_binds_reader_and_host_challenge_and_expires_from_issue_time() {
        let key = SigningKey::from_slice(&[9; 32]).unwrap();
        let scope = Open {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::View,
        };
        let trust = SharedBrokerTrust {
            recipient: RecipientIdentity {
                vault: scope.vault,
                principal: PrincipalId([4; 16]),
                kind: RecipientKind::Credential,
                record_id: [5; 16],
                key_id: [6; 16],
            },
            profile: scope.profile,
            key: *key.verifying_key(),
        };
        let pins = wire::ReaderPins {
            broker_image: [7; 32],
            reader_image: [8; 32],
            publisher: [9; 32],
        };
        let binding = [10; 32];
        let challenge = |pins, binding| {
            PendingReaderEvidence::begin(
                &trust,
                pins,
                binding,
                scope,
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap()
        };
        let claims = wire::Claims {
            pins,
            presence_ms: 400,
        };
        let signed = |pending: &PendingReaderEvidence<'_>, binding, scope, claims| {
            let message = wire::signed_message(
                wire::decode_challenge(&pending.challenge()).unwrap(),
                binding,
                scope,
                trust.recipient.principal.0,
                trust.recipient.record_id,
                trust.recipient.key_id,
                claims,
            )
            .unwrap();
            let signature: Signature = key.sign(&message);
            wire::Proof {
                claims,
                signature: signature.to_bytes().into(),
            }
            .encode()
            .unwrap()
        };
        let pending = challenge(pins, binding);
        let frame = signed(&pending, binding, scope, claims);
        let expiry = pending.issued + Duration::from_millis(400);
        assert_eq!(pending.deadline() - pending.issued, Duration::from_secs(2));
        assert_eq!(
            pending
                .verify_at(&frame, expiry - Duration::from_millis(1))
                .unwrap()
                .expires_at(),
            expiry
        );

        let pending = challenge(pins, binding);
        let frame = signed(&pending, binding, scope, claims);
        let expiry = pending.issued + Duration::from_millis(400);
        assert!(pending.verify_at(&frame, expiry).is_err());
        let other = challenge(pins, binding);
        let now = other.issued;
        assert!(other.verify_at(&frame, now).is_err());

        let pending = challenge(pins, binding);
        let mut proof = wire::Proof::decode(&signed(&pending, binding, scope, claims)).unwrap();
        proof.claims.presence_ms += 1;
        let now = pending.issued;
        assert!(pending.verify_at(&proof.encode().unwrap(), now).is_err());

        for (signed_binding, signed_scope, signed_claims) in [
            ([11; 32], scope, claims),
            (
                binding,
                Open {
                    mode: Mode::Edit,
                    ..scope
                },
                claims,
            ),
            (
                binding,
                Open {
                    resource: ResourceId([12; 16]),
                    ..scope
                },
                claims,
            ),
            (
                binding,
                scope,
                wire::Claims {
                    pins: wire::ReaderPins {
                        broker_image: [13; 32],
                        ..pins
                    },
                    ..claims
                },
            ),
        ] {
            let pending = challenge(pins, binding);
            let frame = signed(&pending, signed_binding, signed_scope, signed_claims);
            let now = pending.issued;
            assert!(pending.verify_at(&frame, now).is_err());
        }
    }
}
