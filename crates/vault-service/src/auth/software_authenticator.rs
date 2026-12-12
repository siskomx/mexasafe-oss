//! In-process WebAuthn assertion and presence fixture for disposable Windows tests.

mod attestation;
mod counter;

use std::{io, path::Path};

use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use vault_core::storage::envelope::{RecipientIdentity, RecipientKey};
use vault_protocol::SessionId;
use zeroize::Zeroizing;

use crate::{coordinator::Coordinator, sessions::PresenceProfile};

use self::counter::CounterJournal;
use super::{
    AssertionRequest,
    ledger::EnrollmentRecord,
    presence::{Connection, Monitor, Observation},
    verify::UnverifiedAssertion,
};

impl UnverifiedAssertion {
    pub(crate) fn fixture_host_signature(&self) -> vault_protocol::sharing::recipient::Assertion<'_> {
        vault_protocol::sharing::recipient::Assertion {
            credential: &self.credential_id,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}

pub(crate) struct SoftwareAuthenticator {
    signing: SigningKey,
    prf_secret: Zeroizing<[u8; 32]>,
    credential_id: [u8; 32],
    recipient: RecipientIdentity,
    rp_id: &'static str,
    counter: u32,
    counter_journal: Option<CounterJournal>,
    monitor: Monitor,
    connection: Option<Connection>,
    removed: bool,
}

impl SoftwareAuthenticator {
    pub(crate) fn new(recipient: RecipientIdentity, rp_id: &'static str) -> Self {
        let signing = loop {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).unwrap();
            if let Ok(key) = SigningKey::from_slice(seed.as_ref()) {
                break key;
            }
        };
        let mut prf_secret = Zeroizing::new([0; 32]);
        getrandom::fill(prf_secret.as_mut()).unwrap();
        let mut credential_id = [0; 32];
        getrandom::fill(&mut credential_id).unwrap();
        Self::from_material(recipient, rp_id, signing, prf_secret, credential_id)
    }

    #[cfg(windows)]
    pub(crate) fn from_folder_first_seed(
        recipient: RecipientIdentity,
        rp_id: &'static str,
        seed: &[u8; 32],
    ) -> Self {
        let derive = |label: &[u8], index: u8| {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(seed).unwrap();
            mac.update(label);
            mac.update(&[index]);
            Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()))
        };
        let signing = (0..=u8::MAX)
            .find_map(|index| SigningKey::from_slice(derive(b"signing", index).as_ref()).ok())
            .expect("folder-first fixture signing key");
        let prf_secret = derive(b"prf", 0);
        let credential_id = *derive(b"credential", 0);
        Self::from_material(recipient, rp_id, signing, prf_secret, credential_id)
    }

    #[cfg(windows)]
    pub(crate) fn restore_fixture_counter(
        &mut self,
        current: &super::ledger::CurrentEnrollment,
        prf_input: [u8; 32],
    ) -> bool {
        if !self
            .enrollment(prf_input)
            .enrolled()
            .is_ok_and(|expected| expected.binding() == current.credential.binding())
        {
            return false;
        }
        self.counter = current.counter;
        true
    }

    pub(crate) fn track_remote_assertions(&mut self, path: &Path) -> io::Result<()> {
        let journal = CounterJournal::open(path)?;
        // The remote verifier may have accepted assertions that never changed
        // the local ledger. Keep the larger of those two counter positions.
        self.counter = self.counter.max(journal.last());
        self.counter_journal = Some(journal);
        Ok(())
    }

    fn from_material(
        recipient: RecipientIdentity,
        rp_id: &'static str,
        signing: SigningKey,
        prf_secret: Zeroizing<[u8; 32]>,
        credential_id: [u8; 32],
    ) -> Self {
        Self {
            signing,
            prf_secret,
            credential_id,
            recipient,
            rp_id,
            counter: 0,
            counter_journal: None,
            monitor: Monitor::new(1, 60_000).unwrap(),
            connection: None,
            removed: false,
        }
    }

    pub(crate) fn enrollment(&self, prf_input: [u8; 32]) -> EnrollmentRecord {
        let public = self.signing.verifying_key().to_sec1_point(false);
        EnrollmentRecord::new(
            self.recipient,
            self.rp_id,
            &self.credential_id,
            public.as_bytes().try_into().unwrap(),
            prf_input,
        )
        .unwrap()
    }

    pub(crate) fn recipient_key(&self, prf_input: [u8; 32]) -> RecipientKey {
        RecipientKey::from_verified_prf(self.recipient, self.prf(prf_input)).unwrap()
    }

    fn prf(&self, input: [u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut salt = Sha256::new();
        salt.update(b"WebAuthn PRF\0");
        salt.update(input);
        let mut mac = Hmac::<Sha256>::new_from_slice(self.prf_secret.as_ref()).unwrap();
        mac.update(&salt.finalize());
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    pub(crate) fn connect(&mut self, authority: &Coordinator) {
        assert!(self.connection.is_none());
        self.connection = Some(self.monitor.register(authority, self.recipient).unwrap());
        self.removed = false;
    }

    // ADR 0776: the installed-service fixture uses the production verifier and presence grant.
    pub(crate) fn verify_fixture_approval(
        &mut self,
        authority: &Coordinator,
        enrollment: &super::ledger::CurrentEnrollment,
        challenge: [u8; 32],
        request: &AssertionRequest,
    ) -> Option<super::verify::VerifiedAssertion> {
        if enrollment.credential.recipient() != self.recipient {
            return None;
        }
        let assertion = self.capture_fixture_assertion(authority, request)?;
        enrollment
            .credential
            .verify(challenge, enrollment.counter, request, assertion)
            .ok()
    }

    #[cfg(windows)]
    pub(crate) fn capture_fixture_assertion(
        &mut self,
        authority: &Coordinator,
        request: &AssertionRequest,
    ) -> Option<UnverifiedAssertion> {
        if self.removed {
            return None;
        }
        if let Some(connection) = self.connection {
            self.monitor.confirmed(authority, connection).ok()?;
        } else {
            self.connect(authority);
        }
        self.assertion(request)
    }

    pub(crate) fn has_recipient(&self, recipient: RecipientIdentity) -> bool {
        self.recipient == recipient
    }

    pub(crate) fn assertion(&mut self, request: &AssertionRequest) -> Option<UnverifiedAssertion> {
        self.connection?;
        if request.rp_id() != self.rp_id || request.credential_id() != self.credential_id {
            return None;
        }
        let counter = self.counter.checked_add(1)?;
        if let Some(journal) = &mut self.counter_journal {
            journal.record(counter).ok()?;
        }
        self.counter = counter;
        let mut authenticator_data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        authenticator_data.push(0x05);
        authenticator_data.extend(self.counter.to_be_bytes());
        let mut signed = authenticator_data.clone();
        signed.extend(Sha256::digest(request.client_data()));
        let signature: Signature = self.signing.sign(&signed);
        Some(UnverifiedAssertion {
            credential_id: self.credential_id.to_vec(),
            authenticator_data,
            signature: signature.to_der().as_bytes().to_vec(),
            prf_output: self.prf(request.prf_input()),
        })
    }

    pub(crate) fn observe(&mut self, authority: &Coordinator, session: SessionId) -> Observation {
        self.try_observe(authority, session).unwrap()
    }

    pub(crate) fn try_observe(
        &mut self,
        authority: &Coordinator,
        session: SessionId,
    ) -> Result<Observation, super::presence::Error> {
        self.monitor.observe(
            authority,
            session,
            self.recipient,
            PresenceProfile::ConnectionMonitored,
        )
    }

    pub(crate) fn confirm_present(&mut self, authority: &Coordinator) {
        let connection = self.connection.expect("connected fixture");
        self.monitor.confirmed(authority, connection).unwrap();
    }

    pub(crate) fn sample_connected(
        &mut self,
        authority: &Coordinator,
    ) -> Result<(), super::presence::Error> {
        match self.connection {
            Some(connection) => self.monitor.confirmed(authority, connection),
            None => Ok(()),
        }
    }

    pub(crate) fn disconnect(&mut self, authority: &Coordinator) {
        self.remove_fixture_key(authority).unwrap();
    }

    pub(crate) fn remove_fixture_key(
        &mut self,
        authority: &Coordinator,
    ) -> Result<(), super::presence::Error> {
        self.removed = true;
        if let Some(connection) = self.connection.take() {
            match self.monitor.removed(authority, connection) {
                Ok(()) | Err(super::presence::Error::ConnectionEnded) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(crate) fn reinsert_fixture_key(&mut self) {
        // The next fresh assertion registers a new watch. Reinsertion itself
        // does not attach a session or extend a lease from the old watch.
        self.removed = false;
    }

    pub(crate) fn start_with_key_removed(&mut self) {
        assert!(self.connection.is_none());
        self.removed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ledger::CurrentEnrollment;
    use vault_core::{policy::PrincipalId, storage::envelope::RecipientKind};
    use vault_protocol::VaultId;

    #[test]
    fn reinserted_key_requires_a_new_assertion_to_observe_presence() {
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Credential,
        };
        let authority = Coordinator::new([5; 8], 1, Vec::new());
        let mut key = SoftwareAuthenticator::new(recipient, "fixture-key.test");
        let mut enrollment = CurrentEnrollment {
            credential: key.enrollment([6; 32]).enrolled().unwrap(),
            counter: 0,
        };
        let first = [7; 32];
        let request = enrollment.request(first).unwrap();
        let assertion = key
            .verify_fixture_approval(&authority, &enrollment, first, &request)
            .unwrap();
        enrollment.counter = assertion.observed_counter();
        let session = SessionId([8; 16]);
        assert!(key.try_observe(&authority, session).is_ok());

        key.disconnect(&authority);
        let fresh = [9; 32];
        let request = enrollment.request(fresh).unwrap();
        assert!(key.try_observe(&authority, session).is_err());
        assert!(
            key.verify_fixture_approval(&authority, &enrollment, fresh, &request)
                .is_none()
        );

        key.reinsert_fixture_key();
        assert!(key.try_observe(&authority, session).is_err());
        let assertion = key
            .verify_fixture_approval(&authority, &enrollment, fresh, &request)
            .unwrap();
        assert_eq!(assertion.challenge(), fresh);
        assert!(assertion.observed_counter() > enrollment.counter);
        assert!(key.try_observe(&authority, session).is_ok());
    }
}
