//! Stage file bytes on the authenticated shared connection before host publication.

use std::{
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

use vault_core::storage::sqlite;
use vault_protocol::{
    Operation,
    document::MAX_CONTENT_BYTES,
    sharing::{lease, save, snapshot::MAX_SHARED_SNAPSHOT_BYTES},
};
use zeroize::Zeroizing;

use super::{
    Connection, ExchangeError, SharedDocumentConnection, transfer::check_waiting_recipient,
    write_frame,
};
use crate::{
    auth::ledger::Ledger,
    coordinator::HostedEdit,
    documents::{DocumentError, SavedVersion, endpoint::private_encrypted_stage},
    ipc::windows::EncryptedAdapterStage,
};

pub(crate) struct StagedCommit {
    pub permit: HostedEdit,
    pub stage: EncryptedAdapterStage,
    pub length: u32,
    pub deadline: Instant,
}

pub(crate) type CommitShared<'a> = dyn FnMut(
        StagedCommit,
        &mut dyn FnMut(bool) -> io::Result<()>,
    ) -> Result<SavedVersion, ExchangeError>
    + 'a;

const COMMIT_POLL_INTERVAL: Duration = Duration::from_millis(200);

pub(super) struct HostUpload {
    request: save::Begin,
    permit: HostedEdit,
    stage: EncryptedAdapterStage,
    received: u32,
}

pub(super) fn recognizes(prefix: [u8; lease::FRAME_BYTES]) -> bool {
    matches!(
        prefix,
        save::BEGIN
            | save::CHUNK
            | save::WINDOW_CHUNK
            | save::COMMIT
            | save::COMMIT_WITH_POLLING
            | save::CANCEL
    )
}

impl SharedDocumentConnection<'_> {
    pub(super) fn serve_hosted_save(
        &mut self,
        prefix: [u8; lease::FRAME_BYTES],
        deadline: Instant,
        ledger: &Ledger,
        current: impl Fn() -> io::Result<()>,
        directory: &Path,
        write_back: &mut CommitShared<'_>,
    ) -> Result<lease::Status, ExchangeError> {
        if prefix == save::BEGIN {
            let request =
                save::Begin::decode(&self.read_save_frame::<{ save::BEGIN_BYTES }>(prefix)?)
                    .map_err(|_| ExchangeError::InvalidDocumentSave)?;
            let admission = self.begin_save(request, directory)?;
            self.finish_save_reply(&request.encode_reply(admission))?;
            return Ok(lease::Status::Active);
        }
        let request =
            save::Continue::decode(&self.read_save_frame::<{ save::STEP_BYTES }>(prefix)?)
                .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        let mut upload = self
            .upload
            .take()
            .ok_or(ExchangeError::InvalidDocumentSave)?;
        if request.id != upload.request.id {
            return Err(ExchangeError::InvalidDocumentSave);
        }
        let outcome = match request.step {
            save::Step::Cancel => save::Outcome::Canceled,
            save::Step::Chunk { offset, length } => {
                let end = offset + length;
                if offset != upload.received
                    || end > upload.request.length
                    || (prefix == save::WINDOW_CHUNK
                        && upload.request.length <= MAX_SHARED_SNAPSHOT_BYTES)
                {
                    return Err(ExchangeError::InvalidDocumentSave);
                }
                let mut remaining = length as usize;
                let mut buffer = Zeroizing::new(vec![0; remaining.min(MAX_CONTENT_BYTES)]);
                while remaining != 0 {
                    self.require_save_scope()?;
                    let count = remaining.min(buffer.len());
                    let bytes = &mut buffer[..count];
                    self.save_connection()?
                        .read_exact(bytes)
                        .map_err(ExchangeError::Io)?;
                    current().map_err(ExchangeError::Io)?;
                    self.require_save_scope()?;
                    upload.stage.write_all(bytes).map_err(ExchangeError::Io)?;
                    remaining -= count;
                }
                upload.received = end;
                self.upload = Some(upload);
                save::Outcome::Staged(end)
            }
            save::Step::CommitPoll => return Err(ExchangeError::InvalidDocumentSave),
            save::Step::Commit | save::Step::CommitWithPolling => {
                if upload.received != upload.request.length {
                    return Err(ExchangeError::InvalidDocumentSave);
                }
                self.require_save_scope()?;
                let polled = request.step == save::Step::CommitWithPolling;
                if !polled && upload.request.length > MAX_SHARED_SNAPSHOT_BYTES {
                    return Err(ExchangeError::InvalidDocumentSave);
                }
                if polled && self.reader_renewal.is_none() {
                    return Err(ExchangeError::InvalidBrokerProof);
                }
                let deadline = if polled {
                    Instant::now() + Duration::from_millis(save::SAVE_TIMEOUT_MS)
                } else {
                    deadline
                };
                let commit = StagedCommit {
                    permit: upload.permit,
                    stage: upload.stage,
                    length: upload.request.length,
                    deadline,
                };
                let current = || {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    current()
                };
                let mut next_poll = Instant::now() + COMMIT_POLL_INTERVAL;
                let mut still_waiting = |waiting: bool| {
                    current()?;
                    self.require_save_scope()
                        .map_err(|_| io::ErrorKind::PermissionDenied)?;
                    if polled && waiting && Instant::now() >= next_poll {
                        self.poll_hosted_commit(ledger, request, &current)
                            .map_err(|_| io::ErrorKind::ConnectionAborted)?;
                        next_poll = Instant::now() + COMMIT_POLL_INTERVAL;
                    }
                    let (connection, _) = self
                        .active
                        .as_ref()
                        .ok_or(io::ErrorKind::ConnectionAborted)?;
                    check_waiting_recipient(&connection.0.get_ref().socket)
                };
                match write_back(commit, &mut still_waiting) {
                    Ok(saved) => {
                        self.served_version = Some(saved.version);
                        save::Outcome::Saved(saved.version)
                    }
                    Err(ExchangeError::Document(DocumentError::StaleVersion)) => {
                        save::Outcome::VersionChanged
                    }
                    Err(ExchangeError::Document(DocumentError::SaveBusy)) => save::Outcome::Busy,
                    Err(
                        ExchangeError::SaveUnconfirmed
                        | ExchangeError::Document(DocumentError::Storage(
                            sqlite::Error::DurabilityUnknown(_),
                        )),
                    ) => save::Outcome::Unconfirmed,
                    Err(_) => save::Outcome::Rejected,
                }
            }
        };
        let frame = request
            .encode_reply(outcome)
            .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        self.finish_save_reply(&frame)?;
        if matches!(
            outcome,
            save::Outcome::VersionChanged | save::Outcome::Unconfirmed
        ) {
            return Ok(lease::Status::Locked);
        }
        Ok(lease::Status::Active)
    }

    fn poll_hosted_commit(
        &mut self,
        ledger: &Ledger,
        commit: save::Continue,
        current: &impl Fn() -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        let pending = commit
            .encode_reply(save::Outcome::Pending)
            .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        self.finish_save_reply(&pending)?;
        let mut prefix = [0; lease::FRAME_BYTES];
        self.read_control_with_renewal(ledger, &mut prefix, current)?;
        if prefix != save::COMMIT_POLL {
            return Err(ExchangeError::InvalidDocumentSave);
        }
        let poll = save::Continue::decode(&self.read_save_frame::<{ save::STEP_BYTES }>(prefix)?)
            .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        if poll.id != commit.id {
            return Err(ExchangeError::InvalidDocumentSave);
        }
        current().map_err(ExchangeError::Io)?;
        self.require_save_scope()
    }

    fn begin_save(
        &mut self,
        request: save::Begin,
        directory: &Path,
    ) -> Result<save::Admission, ExchangeError> {
        if self.upload.is_some() {
            return Ok(save::Admission::Unavailable);
        }
        let (_, lease) = self.active.as_ref().ok_or(ExchangeError::Closed)?;
        let permit = match lease.hosted_edit(request.base) {
            Ok(permit) if self.broker_verified => permit,
            _ => return Ok(save::Admission::Denied),
        };
        if self.served_version != Some(request.base) {
            return Ok(save::Admission::VersionChanged);
        }
        let Some(limit) = self.write_limit else {
            return Ok(save::Admission::Denied);
        };
        if request.length > limit {
            return Ok(save::Admission::TooLarge);
        }
        let stage = match private_encrypted_stage(directory) {
            Ok(stage) => stage,
            Err(_) => return Ok(save::Admission::Unavailable),
        };
        self.require_save_scope()?;
        self.upload = Some(HostUpload {
            request,
            stage,
            permit,
            received: 0,
        });
        Ok(save::Admission::Ready)
    }

    fn require_save_scope(&self) -> Result<(), ExchangeError> {
        let scope = self.approval;
        self.with_access(scope.resource, scope.profile, Operation::Edit, || ())
    }

    fn read_save_frame<const N: usize>(
        &mut self,
        prefix: [u8; lease::FRAME_BYTES],
    ) -> Result<[u8; N], ExchangeError> {
        let mut frame = [0; N];
        frame[..prefix.len()].copy_from_slice(&prefix);
        self.save_connection()?
            .read_exact(&mut frame[prefix.len()..])
            .map_err(ExchangeError::Io)?;
        Ok(frame)
    }

    fn save_connection(&mut self) -> Result<&mut Connection, ExchangeError> {
        self.active
            .as_mut()
            .map(|(connection, _)| connection)
            .ok_or(ExchangeError::Closed)
    }

    fn finish_save_reply(&mut self, bytes: &[u8]) -> Result<(), ExchangeError> {
        let connection = self.save_connection()?;
        write_frame(connection, bytes)?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)
    }
}
