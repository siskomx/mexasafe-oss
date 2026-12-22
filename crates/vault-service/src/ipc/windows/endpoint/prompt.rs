//! A one-shot pipe reserved for a pinned, suspended approval prompt.

use std::{
    os::windows::io::AsHandle,
    thread,
    time::{Duration, Instant},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{
    SessionId,
    prompt::{self, enrollment},
    sharing::recipient as signed_evidence,
};
use zeroize::Zeroizing;

use super::{BoundPeer, DispatchError, Error as PipeError, Pipe, worker_pipe};
use crate::auth::{
    ledger::CurrentEnrollment,
    prompt as adapter,
    registration::{self, ConfirmedEnrollment, EnrollmentError},
    verify::VerifiedAssertion,
    windows::{
        RegistrationCapture,
        attestation::{self, TrustedModel},
    },
};
use crate::sharing::{
    Connection, ExchangeError, RecipientChallenge, SharedEnrollmentClient,
    SharedEnrollmentExchangeError, SharedEnrollmentPrepared,
};

const POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Debug)]
pub enum Error {
    Pipe(PipeError),
    Frame(prompt::Error),
    Assertion(adapter::Error),
    Registration(registration::Error),
    Attestation(attestation::Error),
    Enrollment(EnrollmentError),
    ApprovalEnded,
    ChangeApplication,
    Shared(ExchangeError),
    SharedEnrollment(SharedEnrollmentExchangeError),
    EnrollmentSignature(signed_evidence::Error),
}

impl From<PipeError> for Error {
    fn from(error: PipeError) -> Self {
        Self::Pipe(error)
    }
}

pub struct Endpoint {
    name: String,
    pipe: Pipe,
    peer: BoundPeer,
    session: SessionId,
}

enum EnrollmentResult {
    Local(Box<ConfirmedEnrollment>),
    Shared(Box<SharedEnrollmentPrepared>),
}

enum EnrollmentDestination {
    Local(Option<[u8; 16]>),
    Shared(Box<SharedEnrollmentClient>),
}

impl Endpoint {
    pub(crate) fn create(
        service_sid: &str,
        peer: BoundPeer,
        session: SessionId,
    ) -> Result<Self, PipeError> {
        let maximum = enrollment::MAX_CAPTURE_BYTES.max(prompt::folder::MAX_OFFER_BYTES);
        let (name, pipe) = worker_pipe(service_sid, &peer, maximum as u32)?;
        Ok(Self {
            name,
            pipe,
            peer,
            session,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Run off the SCM loop. Check pending authority before sending and
    /// throughout the wait. The caller must still recheck it at key release.
    pub fn exchange(
        self,
        offer: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_document(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::encode_offer,
        )
    }

    pub fn exchange_shared_view_local(
        self,
        offer: &prompt::SharedViewOffer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        if offer.stage != prompt::SharedViewStage::Local {
            return Err(Error::Frame(prompt::Error::InvalidScope));
        }
        self.exchange_document(
            &offer.document,
            enrollment,
            deadline,
            require_current,
            |_, upload| prompt::encode_shared_view_offer(offer, upload),
        )
    }

    /// Keep the pinned host connection in the service while the approved
    /// local prompt captures the signature for its exact challenge.
    pub fn exchange_shared_recipient(
        self,
        shared: &prompt::SharedViewOffer<'_>,
        enrollment: &CurrentEnrollment,
        host: RecipientChallenge,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<Connection>, Error> {
        let offer = &shared.document;
        let challenge = host.challenge();
        if shared.stage != prompt::SharedViewStage::Host
            || challenge.challenge != offer.binding.challenge
            || challenge.rp_id != offer.rp_id
            || challenge.credential != offer.credential
            || enrollment.credential.recipient().vault != offer.scope.vault
        {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::MAX_SHARED_VIEW_OFFER_BYTES]);
        let used = prompt::encode_shared_view_offer(shared, &mut upload).map_err(Error::Frame)?;
        self.exchange_host_assertion(
            enrollment,
            host,
            (offer.binding, &upload[..used]),
            deadline,
            require_current,
        )
    }

    pub(crate) fn exchange_shared_browse(
        self,
        offer: &prompt::shared_browse::Offer<'_>,
        enrollment: &CurrentEnrollment,
        host: RecipientChallenge,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<Connection>, Error> {
        let challenge = host.challenge();
        if challenge.challenge != offer.binding.challenge
            || challenge.rp_id != offer.rp_id
            || challenge.credential != offer.credential
            || enrollment.credential.recipient().vault != offer.vault
        {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::shared_browse::MAX_OFFER_BYTES]);
        let used = prompt::shared_browse::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_host_assertion(
            enrollment,
            host,
            (offer.binding, &upload[..used]),
            deadline,
            require_current,
        )
    }

    fn exchange_host_assertion(
        self,
        enrollment: &CurrentEnrollment,
        host: RecipientChallenge,
        (binding, upload): (prompt::Binding, &[u8]),
        deadline: Instant,
        mut require_current: impl FnMut() -> bool,
    ) -> Result<Option<Connection>, Error> {
        let capture = self.exchange_assertion_with(
            binding,
            upload,
            deadline,
            &mut require_current,
            |frame| adapter::verify_shared_capture(enrollment, binding, frame),
        )?;
        let Some(capture) = capture else {
            return Ok(None);
        };
        check_current(deadline, &mut require_current)?;
        let connection = host
            .submit_before(capture.assertion(), deadline)
            .and_then(|submitted| submitted.confirm_before(deadline))
            .map_err(Error::Shared)?;
        check_current(deadline, &mut require_current)?;
        Ok(Some(connection))
    }

    pub fn exchange_metadata(
        self,
        offer: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_document(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::encode_metadata_offer,
        )
    }

    pub fn exchange_renewal(
        self,
        offer: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_document(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::encode_renewal_offer,
        )
    }

    fn exchange_document(
        self,
        offer: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        encode: impl FnOnce(&prompt::Offer<'_>, &mut [u8]) -> Result<usize, prompt::Error>,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::MAX_SHARED_VIEW_OFFER_BYTES]);
        let used = encode(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_database(
        self,
        offer: &prompt::database::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::database::MAX_OFFER_BYTES]);
        let used = prompt::database::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_folder(
        self,
        offer: &prompt::folder::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::folder::MAX_OFFER_BYTES]);
        let used = prompt::folder::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_import(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::import::encode_offer,
        )
    }

    pub(crate) fn exchange_create_folder(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::import::encode_create_folder,
        )
    }

    pub(crate) fn exchange_file_copy(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        create: bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            if create {
                prompt::import::encode_create_file
            } else {
                prompt::import::encode_file_copy
            },
        )
    }

    pub fn exchange_export(
        self,
        offer: &prompt::export::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::export::MAX_OFFER_BYTES]);
        let used = prompt::export::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_handoff(
        self,
        offer: &prompt::handoff::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::handoff::MAX_OFFER_BYTES]);
        let used = prompt::handoff::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub(crate) fn exchange_history_preview(
        self,
        offer: &prompt::HistoryPreviewOffer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_versioned_document(
            &offer.document,
            enrollment,
            deadline,
            require_current,
            |output| prompt::encode_history_preview_offer(offer, output),
        )
    }

    pub(crate) fn exchange_checkpoint(
        self,
        offer: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_versioned_document(offer, enrollment, deadline, require_current, |output| {
            prompt::encode_checkpoint_offer(offer, output)
        })
    }

    pub(crate) fn exchange_versioned_open(
        self,
        offer: &prompt::VersionedOpenOffer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_versioned_document(
            &offer.document,
            enrollment,
            deadline,
            require_current,
            |output| prompt::encode_versioned_open_offer(offer, output),
        )
    }

    fn exchange_versioned_document(
        self,
        document: &prompt::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, prompt::Error>,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            document.binding,
            document.rp_id,
            document.credential,
            document.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::MAX_HISTORY_PREVIEW_OFFER_BYTES]);
        let used = encode(&mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            document.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_document_change(
        self,
        offer: &prompt::document_change::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::document_change::MAX_OFFER_BYTES]);
        let used =
            prompt::document_change::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_sqlite_setup(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::import::encode_sqlite_setup,
        )
    }

    pub fn exchange_postgres_setup(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::import::encode_postgres_setup,
        )
    }

    pub fn exchange_sqlserver_setup(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_setup(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::import::encode_sqlserver_setup,
        )
    }

    fn exchange_setup(
        self,
        offer: &prompt::import::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        encode: impl FnOnce(&prompt::import::Offer<'_>, &mut [u8]) -> Result<usize, prompt::Error>,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::import::MAX_OFFER_BYTES]);
        let used = encode(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_migration(
        self,
        offer: &prompt::migration::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_folder_inventory(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::migration::encode_offer,
        )
    }

    pub(crate) fn exchange_folder_copy(
        self,
        offer: &prompt::migration::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_folder_inventory(
            offer,
            enrollment,
            deadline,
            require_current,
            prompt::migration::encode_copy_offer,
        )
    }

    fn exchange_folder_inventory(
        self,
        offer: &prompt::migration::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        encode: impl FnOnce(&prompt::migration::Offer<'_>, &mut [u8]) -> Result<usize, prompt::Error>,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::migration::MAX_OFFER_BYTES]);
        let used = encode(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    pub fn exchange_share(
        self,
        offer: &prompt::share::Offer<'_>,
        enrollment: &CurrentEnrollment,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.check_assertion_request(
            enrollment,
            offer.binding,
            offer.rp_id,
            offer.credential,
            offer.prf_input,
        )?;
        let mut upload = Zeroizing::new(vec![0; prompt::share::MAX_OFFER_BYTES]);
        let used = prompt::share::encode_offer(offer, &mut upload).map_err(Error::Frame)?;
        self.exchange_assertion(
            offer.binding,
            enrollment,
            &upload[..used],
            deadline,
            require_current,
        )
    }

    fn check_assertion_request(
        &self,
        enrollment: &CurrentEnrollment,
        binding: prompt::Binding,
        rp_id: &str,
        credential: &[u8],
        prf_input: [u8; 32],
    ) -> Result<(), Error> {
        if binding.session != self.session {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        let enrolled = enrollment
            .request(binding.challenge)
            .map_err(|error| Error::Assertion(adapter::Error::Request(error)))?;
        if rp_id != enrolled.rp_id()
            || credential != enrolled.credential_id()
            || prf_input != enrolled.prf_input()
        {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        Ok(())
    }

    fn exchange_assertion(
        self,
        binding: prompt::Binding,
        enrollment: &CurrentEnrollment,
        upload: &[u8],
        deadline: Instant,
        mut require_current: impl FnMut() -> bool,
    ) -> Result<Option<VerifiedAssertion>, Error> {
        self.exchange_assertion_with(binding, upload, deadline, &mut require_current, |frame| {
            adapter::verify_capture(enrollment, binding, frame)
        })
    }

    fn exchange_assertion_with<T>(
        mut self,
        binding: prompt::Binding,
        upload: &[u8],
        deadline: Instant,
        require_current: &mut impl FnMut() -> bool,
        verify: impl FnOnce(&[u8]) -> Result<Option<T>, adapter::Error>,
    ) -> Result<Option<T>, Error> {
        let mut frame = Zeroizing::new(vec![0; prompt::MAX_REPLY_BYTES]);
        self.wait_message(&mut frame[..prompt::HELLO_BYTES], deadline, require_current)
            .and_then(|size| {
                prompt::check_hello(self.session, &frame[..size]).map_err(Error::Frame)
            })?;
        self.send_message(upload, deadline, require_current)?;

        let size = self.wait_message(&mut frame, deadline, require_current)?;
        check_current(deadline, require_current)?;
        let verified = match verify(&frame[..size]) {
            Err(adapter::Error::ChangeApplication) if prompt::allows_application_change(upload) => {
                Err(Error::ChangeApplication)
            }
            other => Ok(other.map_err(Error::Assertion)?),
        };
        drop(frame);
        if matches!(verified, Ok(Some(_))) {
            // ADR 0766 stage 6: count every accepted assertion.
            crate::host::record_hardware_approval(binding.session.0, prompt::offer_kind(upload));
        }

        let receipt = prompt::encode_receipt(binding).map_err(Error::Frame)?;
        self.send_message(&receipt, deadline, require_current)?;
        verified
    }

    /// Enrollment uses the same pinned prompt peer for both ceremonies.
    /// The caller supplies authorized scope and independently trusted model
    /// policy. Ledger commit remains subject to current management authority.
    pub(crate) fn exchange_enrollment(
        self,
        creation: &enrollment::Creation<'_>,
        model: &TrustedModel<'_>,
        reserved_record: Option<[u8; 16]>,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
    ) -> Result<Option<ConfirmedEnrollment>, Error> {
        if reserved_record.is_some() && creation.purpose != enrollment::Purpose::Initial {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        match self.exchange_enrollment_for(
            creation,
            model,
            deadline,
            require_current,
            EnrollmentDestination::Local(reserved_record),
        )? {
            Some(EnrollmentResult::Local(confirmation)) => Ok(Some(*confirmation)),
            None => Ok(None),
            Some(EnrollmentResult::Shared(_)) => Err(Error::ApprovalEnded),
        }
    }

    pub(crate) fn exchange_shared_enrollment(
        self,
        creation: &enrollment::Creation<'_>,
        model: &TrustedModel<'_>,
        deadline: Instant,
        require_current: impl FnMut() -> bool,
        host: SharedEnrollmentClient,
    ) -> Result<Option<SharedEnrollmentPrepared>, Error> {
        match self.exchange_enrollment_for(
            creation,
            model,
            deadline,
            require_current,
            EnrollmentDestination::Shared(Box::new(host)),
        )? {
            Some(EnrollmentResult::Shared(confirmation)) => Ok(Some(*confirmation)),
            None => Ok(None),
            Some(EnrollmentResult::Local(_)) => Err(Error::ApprovalEnded),
        }
    }

    fn exchange_enrollment_for(
        mut self,
        creation: &enrollment::Creation<'_>,
        model: &TrustedModel<'_>,
        deadline: Instant,
        mut require_current: impl FnMut() -> bool,
        destination: EnrollmentDestination,
    ) -> Result<Option<EnrollmentResult>, Error> {
        if creation.binding.session != self.session {
            return Err(Error::Frame(prompt::Error::WrongBinding));
        }
        let request = registration::Request::new(
            creation.rp_id,
            PrincipalId(creation.principal),
            creation.user_label,
            creation.binding.challenge,
        )
        .map_err(Error::Registration)?;
        let mut frame = Zeroizing::new(vec![0; enrollment::MAX_CAPTURE_BYTES]);
        let mut upload = Zeroizing::new(vec![0; enrollment::MAX_CREATION_BYTES]);
        let used = enrollment::encode_creation(creation, &mut upload).map_err(Error::Frame)?;
        let size = self.wait_message(
            &mut frame[..prompt::HELLO_BYTES],
            deadline,
            &mut require_current,
        )?;
        prompt::check_hello(self.session, &frame[..size]).map_err(Error::Frame)?;
        self.send_message(&upload[..used], deadline, &mut require_current)?;
        drop(upload);

        let size = self.wait_message(&mut frame, deadline, &mut require_current)?;
        let capture =
            enrollment::decode_capture(creation.binding, &frame[..size]).map_err(Error::Frame)?;
        let Some(capture) = capture else {
            let receipt = prompt::encode_receipt(creation.binding).map_err(Error::Frame)?;
            self.send_message(&receipt, deadline, &mut require_current)?;
            return Ok(None);
        };
        let capture = RegistrationCapture {
            credential_id: capture.credential.to_vec(),
            authenticator_data: capture.authenticator_data.to_vec(),
            attestation_object: capture.attestation_object.to_vec(),
        };
        check_current(deadline, &mut require_current)?;
        let attested = attestation::verify_packed_attestation(&request, &capture, model)
            .map_err(Error::Attestation)?;
        let (pending, host) = match destination {
            EnrollmentDestination::Shared(host) => {
                let identity = host.identity();
                let confirmation = host
                    .attest(enrollment::Capture {
                        credential: &capture.credential_id,
                        authenticator_data: &capture.authenticator_data,
                        attestation_object: &capture.attestation_object,
                    })
                    .map_err(Error::SharedEnrollment)?;
                let pending = attested
                    .begin_recipient_enrollment(identity, confirmation.request())
                    .map_err(Error::Enrollment)?;
                (pending, Some(confirmation))
            }
            EnrollmentDestination::Local(record) => {
                let pending = match record {
                    Some(record) => attested.begin_reserved_enrollment(creation.vault, record),
                    None => attested.begin_enrollment(creation.vault),
                }
                .map_err(Error::Enrollment)?;
                (pending, None)
            }
        };
        check_current(deadline, &mut require_current)?;
        let assertion = pending.request();
        let binding = prompt::Binding {
            challenge: assertion.challenge(),
            ..creation.binding
        };
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        let verify_for_ms = u32::try_from(timeout)
            .unwrap_or(u32::MAX)
            .min(creation.verify_for_ms);
        let offer = enrollment::Confirmation {
            binding,
            verify_for_ms,
            rp_id: assertion.rp_id(),
            credential: assertion.credential_id(),
            prf_input: assertion.prf_input(),
        };
        let mut upload = Zeroizing::new(vec![0; enrollment::MAX_CONFIRMATION_BYTES]);
        let used = enrollment::encode_confirmation(creation.binding, &offer, &mut upload)
            .map_err(Error::Frame)?;
        self.send_message(&upload[..used], deadline, &mut require_current)?;
        drop(upload);
        let size = self.wait_message(
            &mut frame[..prompt::MAX_REPLY_BYTES],
            deadline,
            &mut require_current,
        )?;
        let reply =
            enrollment::decode_confirmation_reply(binding, &frame[..size]).map_err(Error::Frame)?;
        check_current(deadline, &mut require_current)?;
        let confirmed = match reply {
            prompt::Reply::Declined => None,
            prompt::Reply::ChangeApplication => return Err(Error::ChangeApplication),
            prompt::Reply::Assertion(assertion) => {
                let signature = host
                    .as_ref()
                    .map(|_| {
                        signed_evidence::Assertion {
                            credential: assertion.credential,
                            authenticator_data: assertion.authenticator_data,
                            signature: assertion.signature,
                        }
                        .encode()
                    })
                    .transpose()
                    .map_err(Error::EnrollmentSignature)?;
                let confirmed = pending
                    .confirm(adapter::copy_assertion(assertion))
                    .map_err(Error::Enrollment)?;
                Some((confirmed, signature))
            }
        };
        drop(frame);
        let receipt = prompt::encode_receipt(binding).map_err(Error::Frame)?;
        self.send_message(&receipt, deadline, &mut require_current)?;
        let Some((confirmed, signature)) = confirmed else {
            return Ok(None);
        };
        let result = match (host, signature) {
            (Some(host), Some(signature)) => {
                check_current(deadline, &mut require_current)?;
                EnrollmentResult::Shared(Box::new(
                    host.prepare_local_commit(self.session, confirmed, signature)
                        .map_err(Error::SharedEnrollment)?,
                ))
            }
            (None, None) => EnrollmentResult::Local(Box::new(confirmed)),
            _ => return Err(Error::ApprovalEnded),
        };
        Ok(Some(result))
    }

    fn send_message(
        &self,
        bytes: &[u8],
        deadline: Instant,
        require_current: &mut impl FnMut() -> bool,
    ) -> Result<(), Error> {
        loop {
            check_current(deadline, require_current)?;
            if self.pipe.try_write(bytes)? {
                return Ok(());
            }
            pause(deadline);
        }
    }

    fn wait_message(
        &mut self,
        frame: &mut [u8],
        deadline: Instant,
        require_current: &mut impl FnMut() -> bool,
    ) -> Result<usize, Error> {
        loop {
            check_current(deadline, require_current)?;
            if self.pipe.try_connect()?
                && let Some(size) = self.pipe.try_read(frame)?
            {
                self.peer
                    .identify_received(self.pipe.handle.as_handle())
                    .map_err(|error| PipeError::Dispatch(DispatchError::Peer(error)))?;
                return Ok(size);
            }
            pause(deadline);
        }
    }
}

fn check_current(
    deadline: Instant,
    require_current: &mut impl FnMut() -> bool,
) -> Result<(), Error> {
    super::check_deadline(deadline)?;
    if !require_current() {
        return Err(Error::ApprovalEnded);
    }
    super::check_deadline(deadline)?;
    Ok(())
}

fn pause(deadline: Instant) {
    thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
}
