//! Serialize recipient uploads and presence proofs on the same host connection.

use std::{
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VersionId,
    broker::Mode,
    document::MAX_CONTENT_BYTES,
    sharing::{save, snapshot::MAX_SHARED_SNAPSHOT_BYTES},
};
use zeroize::Zeroizing;

use super::{
    Connection, ExchangeError, MonitorCommand, SharedDocumentClient, SharedDocumentMonitor,
    write_frame,
};
use crate::{documents::DocumentError, ipc::windows::ReadyEncryptedAdapterStage};

const RENEW_BEFORE: Duration = Duration::from_millis(500);
const SAVE_POLL: Duration = Duration::from_millis(20);

#[derive(Default)]
struct UploadState {
    canceled: AtomicBool,
    commit_sent: AtomicBool,
}

pub(super) struct Upload {
    source: ReadyEncryptedAdapterStage,
    request: save::Begin,
    deadline: Instant,
    state: Arc<UploadState>,
    reply: SyncSender<Result<VersionId, ExchangeError>>,
}

impl SharedDocumentMonitor {
    pub(crate) fn save_workspace(
        &self,
        base: VersionId,
        length: u32,
        source: ReadyEncryptedAdapterStage,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<VersionId, ExchangeError> {
        check().map_err(ExchangeError::Io)?;
        if self.deadline().is_none() {
            return Err(ExchangeError::Closed);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id)
            .map_err(|error| ExchangeError::Document(DocumentError::Entropy(error)))?;
        let request = save::Begin {
            id: RequestId(id),
            base,
            length,
        };
        request
            .encode()
            .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        let state = Arc::new(UploadState::default());
        let deadline = Instant::now() + Duration::from_millis(save::SAVE_TIMEOUT_MS);
        let (reply, result) = mpsc::sync_channel(1);
        self.commands
            .try_send(MonitorCommand::Save(Upload {
                source,
                request,
                deadline,
                state: Arc::clone(&state),
                reply,
            }))
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => ExchangeError::Document(DocumentError::SaveBusy),
                mpsc::TrySendError::Disconnected(_) => ExchangeError::Closed,
            })?;
        loop {
            match result.recv_timeout(SAVE_POLL) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) if Instant::now() < deadline && check().is_ok() => {}
                _ => {
                    state.canceled.store(true, Ordering::SeqCst);
                    self.close();
                    return Err(if state.commit_sent.load(Ordering::SeqCst) {
                        ExchangeError::SaveUnconfirmed
                    } else {
                        ExchangeError::Closed
                    });
                }
            }
        }
    }
}

impl SharedDocumentClient {
    pub(super) fn answer_save(&mut self, mut upload: Upload) -> bool {
        let outcome = self.upload_workspace(&mut upload);
        let keep = matches!(
            &outcome,
            Ok(_)
                | Err(ExchangeError::Document(
                    DocumentError::SaveBusy | DocumentError::TooLarge
                ))
        );
        let _ = upload.reply.send(outcome);
        keep
    }

    fn upload_workspace(&mut self, upload: &mut Upload) -> Result<VersionId, ExchangeError> {
        if self.scope.mode != Mode::Edit
            || !self.bound
            || !self.snapshot_received
            || self.reader_heartbeat.is_none()
        {
            return Err(ExchangeError::WrongDocumentScope);
        }
        let request = upload.request;
        let connection = self.save_connection(upload, true)?;
        write_frame(
            connection,
            &request
                .encode()
                .map_err(|_| ExchangeError::InvalidDocumentSave)?,
        )?;
        let mut admission = [0; save::REPLY_BYTES];
        read_save_reply(connection, &mut admission)?;
        match request
            .decode_reply(&admission)
            .map_err(|_| ExchangeError::InvalidDocumentSave)?
        {
            save::Admission::Ready => {}
            save::Admission::VersionChanged => {
                return Err(ExchangeError::Document(DocumentError::StaleVersion));
            }
            save::Admission::Unavailable => {
                return Err(ExchangeError::Document(DocumentError::SaveBusy));
            }
            save::Admission::TooLarge => {
                return Err(ExchangeError::Document(DocumentError::TooLarge));
            }
            save::Admission::Denied => return Err(ExchangeError::WrongDocumentScope),
        }
        let mut chunk = Zeroizing::new(vec![0; (request.length as usize).min(MAX_CONTENT_BYTES)]);
        let window = if request.length > MAX_SHARED_SNAPSHOT_BYTES {
            save::MAX_SAVE_WINDOW_BYTES
        } else {
            MAX_CONTENT_BYTES as u32
        };
        let mut offset = 0;
        while offset < request.length {
            let length = (request.length - offset).min(window);
            let connection = self.save_connection(upload, false)?;
            let step = save::Continue {
                id: request.id,
                step: save::Step::Chunk { offset, length },
            };
            write_frame(
                connection,
                &step
                    .encode()
                    .map_err(|_| ExchangeError::InvalidDocumentSave)?,
            )?;
            let mut remaining = length as usize;
            while remaining != 0 {
                if upload.state.canceled.load(Ordering::SeqCst) {
                    return Err(ExchangeError::Closed);
                }
                let count = remaining.min(chunk.len());
                let bytes = &mut chunk[..count];
                upload.source.read_exact(bytes).map_err(ExchangeError::Io)?;
                write_frame(connection, bytes)?;
                remaining -= count;
            }
            offset += length;
            if read_outcome(connection, step)? != save::Outcome::Staged(offset) {
                return Err(ExchangeError::InvalidDocumentSave);
            }
        }
        let connection = self.save_connection(upload, true)?;
        let commit = save::Continue {
            id: request.id,
            step: save::Step::CommitWithPolling,
        };
        let frame = commit
            .encode()
            .map_err(|_| ExchangeError::InvalidDocumentSave)?;
        upload.state.commit_sent.store(true, Ordering::SeqCst);
        if upload.state.canceled.load(Ordering::SeqCst) {
            return Err(ExchangeError::Closed);
        }
        write_frame(connection, &frame).map_err(|_| ExchangeError::SaveUnconfirmed)?;
        let mut outcome =
            read_outcome(connection, commit).map_err(|_| ExchangeError::SaveUnconfirmed)?;
        let poll = save::Continue {
            id: request.id,
            step: save::Step::CommitPoll,
        };
        let frame = poll.encode().map_err(|_| ExchangeError::SaveUnconfirmed)?;
        while outcome == save::Outcome::Pending {
            let connection = self
                .save_connection(upload, false)
                .map_err(|_| ExchangeError::SaveUnconfirmed)?;
            write_frame(connection, &frame).map_err(|_| ExchangeError::SaveUnconfirmed)?;
            outcome = read_outcome(connection, poll).map_err(|_| ExchangeError::SaveUnconfirmed)?;
        }
        match outcome {
            save::Outcome::Saved(version) if version != request.base => Ok(version),
            save::Outcome::Busy => Err(ExchangeError::Document(DocumentError::SaveBusy)),
            save::Outcome::VersionChanged => {
                Err(ExchangeError::Document(DocumentError::StaleVersion))
            }
            save::Outcome::Rejected => Err(ExchangeError::WrongDocumentScope),
            _ => Err(ExchangeError::SaveUnconfirmed),
        }
    }

    fn save_connection(
        &mut self,
        upload: &Upload,
        renew: bool,
    ) -> Result<&mut Connection, ExchangeError> {
        if upload.state.canceled.load(Ordering::SeqCst) || Instant::now() >= upload.deadline {
            return Err(ExchangeError::Closed);
        }
        let deadline = self.deadline().ok_or(ExchangeError::Closed)?;
        if renew || deadline.saturating_duration_since(Instant::now()) <= RENEW_BEFORE {
            self.refresh()?;
        }
        let deadline = self
            .deadline()
            .ok_or(ExchangeError::Closed)?
            .min(upload.deadline);
        if upload.state.canceled.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return Err(ExchangeError::Closed);
        }
        let connection = self.connection.as_mut().ok_or(ExchangeError::Closed)?;
        connection.0.get_mut().deadline = Some(deadline);
        Ok(connection)
    }
}

fn read_save_reply(connection: &mut Connection, frame: &mut [u8]) -> Result<(), ExchangeError> {
    connection.read_exact(frame).map_err(ExchangeError::Io)?;
    connection
        .0
        .get_mut()
        .finish_handshake()
        .map_err(ExchangeError::Io)
}

fn read_outcome(
    connection: &mut Connection,
    request: save::Continue,
) -> Result<save::Outcome, ExchangeError> {
    let mut frame = [0; save::OUTCOME_BYTES];
    read_save_reply(connection, &mut frame)?;
    request
        .decode_reply(&frame)
        .map_err(|_| ExchangeError::InvalidDocumentSave)
}
