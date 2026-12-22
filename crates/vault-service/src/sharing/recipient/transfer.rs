//! Transfer one authenticated snapshot between approved service workers.

use std::{
    io,
    net::Shutdown,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    Operation,
    broker::Mode,
    document::{MAX_CONTENT_BYTES, MAX_OPEN_BYTES},
    sharing::{
        lease, protected_folder_evidence::PROTECTED_SHARE_PROFILE, reader_evidence, snapshot,
    },
};

use super::{
    CollectionKey, Connection, Coordinator, ExchangeError, Ledger, Read, SharedDocumentClient,
    SharedDocumentConnection, Store, Zeroizing, write_frame,
};
use crate::{coordinator::DocumentTarget, documents::DocumentError};

impl SharedDocumentConnection<'_> {
    /// Serve one snapshot on an activated, broker-verified host connection.
    /// A failed request drops both this connection and its lease.
    pub fn serve_broker_document_read(
        &mut self,
        ledger: &Ledger,
        store: &Store,
        key: &CollectionKey,
    ) -> Result<(), ExchangeError> {
        self.serve_snapshot(
            ledger,
            |document, _, request| {
                let read =
                    document.prepare_document_read_with_limit(ledger, store, key, request.limit)?;
                Ok((read, MAX_OPEN_BYTES))
            },
            || Ok(()),
        )
    }

    #[cfg(windows)]
    pub(crate) fn serve_source_snapshot(
        &mut self,
        ledger: &Ledger,
        capture: impl FnOnce(
            Instant,
            u32,
            &mut dyn FnMut(bool) -> Result<Instant, ExchangeError>,
        ) -> Result<crate::documents::shared::HostedSnapshot, ExchangeError>,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        self.serve_snapshot(
            ledger,
            |document, deadline, request| {
                let approval = document.approval;
                let polled = request.delivery == snapshot::Delivery::PolledCapture;
                let cutoff = if polled {
                    Instant::now()
                        + Duration::from_millis(
                            vault_protocol::broker::INITIAL_DOCUMENT_DELIVERY_MS,
                        )
                } else {
                    deadline
                };
                let mut next_poll = Instant::now() + CAPTURE_POLL_INTERVAL;
                let mut still_receiving = |waiting: bool| {
                    if Instant::now() >= cutoff {
                        return Err(ExchangeError::Io(io::ErrorKind::TimedOut.into()));
                    }
                    current().map_err(ExchangeError::Io)?;
                    document.with_access(
                        approval.resource,
                        approval.profile,
                        Operation::View,
                        || (),
                    )?;
                    if polled && waiting && Instant::now() >= next_poll {
                        let pending = snapshot::Reply::CapturePending
                            .encode()
                            .map_err(|_| ExchangeError::InvalidDocumentRead)?;
                        document.send_snapshot_part(&pending)?;
                        document.require_capture_poll(ledger, &current, Some(cutoff))?;
                        next_poll = Instant::now() + CAPTURE_POLL_INTERVAL;
                    }
                    let (connection, lease) =
                        document.active.as_ref().ok_or(ExchangeError::Closed)?;
                    check_waiting_recipient(&connection.0.get_ref().socket)
                        .map_err(ExchangeError::Io)?;
                    Ok(lease
                        .transfer_deadline()
                        .map_err(ExchangeError::Authority)?
                        .min(cutoff))
                };
                let staged = capture(cutoff, request.limit, &mut still_receiving)?;
                document.with_access(
                    approval.resource,
                    approval.profile,
                    Operation::View,
                    || (),
                )?;
                let read =
                    document.install_shared_snapshot(staged.version, staged.length, staged.content);
                Ok((read, staged.host_limit))
            },
            &current,
        )
    }

    fn serve_snapshot(
        &mut self,
        ledger: &Ledger,
        capture: impl FnOnce(
            &mut Self,
            Instant,
            snapshot::Request,
        ) -> Result<(super::SharedRead, u32), ExchangeError>,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        let result = self.transfer_broker_document(ledger, capture, current);
        match result {
            Ok((version, write_limit)) => {
                self.served_version = Some(version);
                self.write_limit = write_limit;
                Ok(())
            }
            Err(error) => {
                self.snapshot = None;
                self.active.take();
                Err(error)
            }
        }
    }

    fn transfer_broker_document(
        &mut self,
        ledger: &Ledger,
        capture: impl FnOnce(
            &mut Self,
            Instant,
            snapshot::Request,
        ) -> Result<(super::SharedRead, u32), ExchangeError>,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(vault_protocol::VersionId, Option<u32>), ExchangeError> {
        if !self.broker_verified {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        if self.served_version.is_some() {
            return Err(ExchangeError::InvalidDocumentRead);
        }
        current().map_err(ExchangeError::Io)?;
        let mut request = [0; snapshot::REQUEST_BYTES];
        let (prefix, bound) = request.split_at_mut(snapshot::REQUEST.len());
        let deadline = self.read_control_with_renewal(ledger, prefix, &current)?;
        let (connection, _) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        let tag: [u8; lease::FRAME_BYTES] = (&*prefix)
            .try_into()
            .map_err(|_| ExchangeError::InvalidDocumentRead)?;
        let request = if snapshot::has_byte_limit(tag) {
            connection.read_exact(bound).map_err(ExchangeError::Io)?;
            snapshot::Request::decode(&request)
        } else {
            snapshot::Request::decode(prefix)
        }
        .map_err(|_| ExchangeError::InvalidDocumentRead)?;
        let windowed = request.delivery != snapshot::Delivery::Continuous;
        if windowed && self.reader_renewal.is_none() {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let approval = self.approval;
        let capture = (|| {
            if request.edit {
                self.with_access(approval.resource, approval.profile, Operation::Edit, || ())?;
            }
            let deadline = if request.delivery == snapshot::Delivery::PolledCapture {
                self.require_capture_poll(ledger, &current, None)?
            } else {
                deadline
            };
            let (metadata, host_limit) = capture(self, deadline, request)?;
            let effective_limit = host_limit.min(request.limit);
            if metadata.length > effective_limit {
                return Err(ExchangeError::Document(DocumentError::TooLarge));
            }
            let header = snapshot::Reply::Ready(metadata)
                .encode()
                .map_err(|_| ExchangeError::InvalidDocumentRead)?;
            current().map_err(ExchangeError::Io)?;
            self.send_snapshot_part(&header)?;
            Ok((metadata, effective_limit, deadline))
        })();
        let (metadata, effective_limit, deadline) = match capture {
            Ok(captured) => captured,
            Err(ExchangeError::Document(error)) => {
                let refusal = match &error {
                    DocumentError::TooLarge => snapshot::Reply::TooLarge,
                    failure if failure.integrity_failed() => snapshot::Reply::IntegrityFailed,
                    _ => return Err(ExchangeError::Document(error)),
                }
                .encode()
                .map_err(|_| ExchangeError::InvalidDocumentRead)?;
                current().map_err(ExchangeError::Io)?;
                self.send_snapshot_part(&refusal)?;
                return Err(ExchangeError::Document(error));
            }
            Err(error) => {
                #[cfg(windows)]
                if matches!(error, ExchangeError::Authority(_))
                    && approval.profile == PROTECTED_SHARE_PROFILE
                    && super::protected_hosted_revocation(ledger, approval, self.hosted_source)?
                        == Some(true)
                {
                    current().map_err(ExchangeError::Io)?;
                    let (connection, _) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
                    connection.0.get_mut().deadline =
                        Some(Instant::now() + super::super::IO_TIMEOUT);
                    let reply = snapshot::Reply::Revoked
                        .encode()
                        .map_err(|_| ExchangeError::InvalidDocumentRead)?;
                    write_frame(connection, &reply)?;
                    return Err(ExchangeError::ShareRevoked);
                }
                return Err(error);
            }
        };
        if request.edit {
            let limit = snapshot::encode_edit_limit(metadata, effective_limit)
                .map_err(|_| ExchangeError::InvalidDocumentRead)?;
            self.with_access(approval.resource, approval.profile, Operation::Edit, || ())?;
            self.send_snapshot_part(&limit)?;
        }

        let mut offset = 0;
        let mut output = Zeroizing::new(vec![0; (metadata.length as usize).min(MAX_CONTENT_BYTES)]);
        while offset < metadata.length {
            current().map_err(ExchangeError::Io)?;
            if windowed && (offset as usize).is_multiple_of(snapshot::WINDOW_BYTES) {
                let mut control = [0; lease::FRAME_BYTES];
                self.read_control_with_renewal(ledger, &mut control, &current)?;
                if control != snapshot::NEXT_WINDOW {
                    return Err(ExchangeError::InvalidDocumentRead);
                }
            }
            let length = (metadata.length - offset).min(MAX_CONTENT_BYTES as u32);
            let chunk = &mut output[..length as usize];
            self.read_document_chunk(metadata.version, offset, length, |bytes| {
                chunk.copy_from_slice(bytes);
                Ok(())
            })?;
            current().map_err(ExchangeError::Io)?;
            self.send_snapshot_part(chunk)?;
            offset += length;
        }

        let mut status = [0; lease::FRAME_BYTES];
        let deadline = if windowed {
            self.read_control_with_renewal(ledger, &mut status, &current)?
        } else {
            let (connection, _) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
            connection
                .read_exact(&mut status)
                .map_err(ExchangeError::Io)?;
            deadline
        };
        current().map_err(ExchangeError::Io)?;
        if self.reply_document_status(&status, deadline, Some(metadata.version))?
            != lease::Status::Active
        {
            return Err(ExchangeError::Closed);
        }
        Ok((metadata.version, request.edit.then_some(effective_limit)))
    }

    fn require_capture_poll(
        &mut self,
        ledger: &Ledger,
        current: &impl Fn() -> io::Result<()>,
        cutoff: Option<Instant>,
    ) -> Result<Instant, ExchangeError> {
        let current = || {
            if cutoff.is_some_and(|cutoff| Instant::now() >= cutoff) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            current()
        };
        let mut control = [0; lease::FRAME_BYTES];
        let deadline = self.read_control_with_renewal(ledger, &mut control, &current)?;
        if control != snapshot::CAPTURE_POLL {
            return Err(ExchangeError::InvalidDocumentRead);
        }
        current().map_err(ExchangeError::Io)?;
        Ok(deadline)
    }

    pub(super) fn read_control_with_renewal(
        &mut self,
        ledger: &Ledger,
        frame: &mut [u8],
        current: &impl Fn() -> io::Result<()>,
    ) -> Result<Instant, ExchangeError> {
        let deadline = self.read_snapshot_prefix(frame)?;
        if frame.starts_with(&reader_evidence::RENEW_REQUEST) {
            self.answer_reader_renewal(ledger, deadline, current)?;
            return self.read_snapshot_prefix(frame);
        }
        Ok(deadline)
    }

    fn read_snapshot_prefix(&mut self, prefix: &mut [u8]) -> Result<Instant, ExchangeError> {
        let (connection, lease) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        let deadline = lease
            .transfer_deadline()
            .map_err(ExchangeError::Authority)?;
        connection.0.get_mut().deadline = Some(deadline);
        connection.read_exact(prefix).map_err(ExchangeError::Io)?;
        Ok(deadline)
    }

    fn send_snapshot_part(&mut self, bytes: &[u8]) -> Result<(), ExchangeError> {
        let approval = self.approval;
        self.with_access(approval.resource, approval.profile, Operation::View, || ())?;
        let (connection, _) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        write_frame(connection, bytes)
    }
}

impl SharedDocumentClient {
    /// Stage a complete snapshot into private broker memory for the exact
    /// active local session. The callback must return immediately and
    /// must not enter the coordinator or perform blocking I/O.
    pub fn receive_broker_document(
        &mut self,
        authority: &Coordinator,
        stage: impl FnOnce(snapshot::Metadata, &[u8]) -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        let result = self.receive_broker_snapshot(
            authority,
            MAX_OPEN_BYTES,
            None,
            |metadata| Ok(Zeroizing::new(vec![0; metadata.length as usize])),
            |staged, offset, bytes| {
                staged[offset..offset + bytes.len()].copy_from_slice(bytes);
                Ok(())
            },
            |metadata, bytes, _| stage(metadata, &bytes),
        );
        if result.is_ok() {
            self.snapshot_received = true;
        } else {
            self.host.close();
            self.connection.take();
        }
        result
    }

    pub(super) fn receive_broker_snapshot<T, R>(
        &mut self,
        authority: &Coordinator,
        byte_limit: u32,
        cutoff: Option<Instant>,
        begin: impl FnOnce(snapshot::Metadata) -> io::Result<T>,
        mut write: impl FnMut(&mut T, usize, &[u8]) -> io::Result<()>,
        finish: impl FnOnce(snapshot::Metadata, T, Option<u32>) -> io::Result<R>,
    ) -> Result<R, ExchangeError> {
        if self.snapshot_received || !self.bound {
            return Err(ExchangeError::InvalidDocumentRead);
        }
        let identity = self
            .broker_identity
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        let (session, caller) = (identity.session, identity.execution);
        let within_cutoff = |deadline| cutoff.map_or(deadline, |cutoff| cutoff.min(deadline));
        let previous = within_cutoff(self.deadline().ok_or(ExchangeError::Closed)?);
        let heartbeat = self.reader_heartbeat.as_deref();
        let target = DocumentTarget {
            session,
            vault: self.scope.vault,
            resource: self.scope.resource,
        };
        let check = || {
            authority
                .with_shared_document_view(caller, target, &self.host, || ())
                .map_err(ExchangeError::Authority)
        };
        let connection = self.connection.as_mut().ok_or(ExchangeError::Closed)?;
        check()?;
        watch_snapshot_transport(connection, &check, |connection| {
            let renew = |connection: &mut Connection, deadline, required| {
                if let Some(heartbeat) = heartbeat
                    && (required || Instant::now() + RENEW_BEFORE >= deadline)
                {
                    let next = heartbeat(connection, deadline).map_err(snapshot_transport)?;
                    if !self.host.renew(next) {
                        return Err(ExchangeError::Closed);
                    }
                    let deadline = within_cutoff(self.host.current().ok_or(ExchangeError::Closed)?);
                    connection.0.get_mut().deadline = Some(deadline);
                    return Ok(deadline);
                }
                Ok(deadline)
            };
            let mut deadline = renew(connection, previous, true)?;
            check()?;
            connection.0.get_mut().deadline = Some(deadline);
            let edit = self.scope.mode == Mode::Edit;
            let delivery = if heartbeat.is_some() {
                snapshot::Delivery::PolledCapture
            } else {
                snapshot::Delivery::Continuous
            };
            let byte_limit = byte_limit.min(delivery.byte_ceiling());
            let request = snapshot::Request {
                limit: byte_limit,
                edit,
                delivery,
            };
            let frame = request
                .encode()
                .map_err(|_| ExchangeError::InvalidDocumentRead)?;
            write_frame(connection, &frame).map_err(snapshot_transport)?;
            let polled = request.delivery == snapshot::Delivery::PolledCapture;
            if polled {
                write_frame(connection, &snapshot::CAPTURE_POLL).map_err(snapshot_transport)?;
            }
            let mut header = [0; snapshot::METADATA_BYTES];
            let metadata = loop {
                connection
                    .read_exact(&mut header)
                    .map_err(ExchangeError::SnapshotTransport)?;
                match snapshot::Reply::decode(&header)
                    .map_err(|_| ExchangeError::InvalidDocumentRead)?
                {
                    snapshot::Reply::CapturePending if polled => {
                        check()?;
                        deadline = renew(connection, deadline, false)?;
                        write_frame(connection, &snapshot::CAPTURE_POLL)
                            .map_err(snapshot_transport)?;
                    }
                    snapshot::Reply::CapturePending => {
                        return Err(ExchangeError::InvalidDocumentRead);
                    }
                    snapshot::Reply::Ready(metadata) => break metadata,
                    snapshot::Reply::TooLarge => {
                        return Err(ExchangeError::Document(DocumentError::TooLarge));
                    }
                    snapshot::Reply::IntegrityFailed => {
                        return Err(ExchangeError::SnapshotIntegrity);
                    }
                    snapshot::Reply::Revoked => {
                        return Err(snapshot_revocation(self.scope.profile));
                    }
                }
            };
            if metadata.length > byte_limit {
                return Err(ExchangeError::Document(DocumentError::TooLarge));
            }
            let write_limit = if request.edit {
                let mut frame = [0; snapshot::EDIT_LIMIT_BYTES];
                check()?;
                connection
                    .read_exact(&mut frame)
                    .map_err(ExchangeError::SnapshotTransport)?;
                Some(
                    snapshot::decode_edit_limit(metadata, frame, byte_limit)
                        .map_err(|_| ExchangeError::InvalidDocumentRead)?,
                )
            } else {
                None
            };
            check()?;
            let mut staged = begin(metadata).map_err(ExchangeError::Io)?;
            let length = metadata.length as usize;
            let mut bytes = Zeroizing::new(vec![0; length.min(MAX_CONTENT_BYTES)]);
            for offset in (0..length).step_by(MAX_CONTENT_BYTES) {
                check()?;
                if polled && offset.is_multiple_of(snapshot::WINDOW_BYTES) {
                    deadline = renew(connection, deadline, false)?;
                    write_frame(connection, &snapshot::NEXT_WINDOW).map_err(snapshot_transport)?;
                }
                let chunk = &mut bytes[..(length - offset).min(MAX_CONTENT_BYTES)];
                connection
                    .read_exact(chunk)
                    .map_err(ExchangeError::SnapshotTransport)?;
                check()?;
                write(&mut staged, offset, chunk).map_err(ExchangeError::Io)?;
            }
            check()?;
            if polled {
                deadline = renew(connection, deadline, false)?;
            }
            let refresh_until = Instant::now() + Duration::from_millis(lease::IDLE_TIMEOUT_MS);
            Connection::exchange_document_status(connection, deadline)
                .map_err(snapshot_transport)?;
            if !self.host.refresh(refresh_until) {
                return Err(ExchangeError::Closed);
            }
            authority
                .with_shared_document_view(caller, target, &self.host, || {
                    finish(metadata, staged, write_limit)
                })
                .map_err(ExchangeError::Authority)?
                .map_err(ExchangeError::Io)
        })
    }
}

const SNAPSHOT_CANCEL_POLL: Duration = Duration::from_millis(50);
const RENEW_BEFORE: Duration = Duration::from_millis(500);
#[cfg(windows)]
const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(200);

fn watch_snapshot_transport<T>(
    connection: &mut Connection,
    current: &(impl Fn() -> Result<(), ExchangeError> + Sync),
    transfer: impl FnOnce(&mut Connection) -> Result<T, ExchangeError>,
) -> Result<T, ExchangeError> {
    let socket = connection
        .0
        .get_ref()
        .socket
        .try_clone()
        .map_err(ExchangeError::Io)?;
    thread::scope(|scope| {
        let (done, completion) = mpsc::channel::<()>();
        let watch = thread::Builder::new()
            .name("mexasafe-shared-snapshot-cancel".into())
            .spawn_scoped(scope, move || {
                while completion.recv_timeout(SNAPSHOT_CANCEL_POLL)
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    if current().is_err() {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            })
            .map_err(ExchangeError::Io)?;
        let result = transfer(connection);
        drop(done);
        watch.join().map_err(|_| ExchangeError::Closed)?;
        result
    })
}

#[cfg(windows)]
pub(super) fn check_waiting_recipient(socket: &std::net::TcpStream) -> io::Result<()> {
    // The host connection thread is the only reader and is waiting for its
    // capture worker. Peek for a closed peer without consuming TLS records.
    let previous = socket.read_timeout()?;
    socket.set_read_timeout(Some(Duration::from_millis(10)))?;
    let result = socket.peek(&mut [0; 1]);
    socket.set_read_timeout(previous)?;
    match result {
        Ok(0) => Err(io::ErrorKind::ConnectionAborted.into()),
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn snapshot_transport(error: ExchangeError) -> ExchangeError {
    match error {
        ExchangeError::Io(error) => ExchangeError::SnapshotTransport(error),
        other => other,
    }
}

fn snapshot_revocation(profile: vault_protocol::ProfileId) -> ExchangeError {
    if profile == PROTECTED_SHARE_PROFILE {
        ExchangeError::ShareRevoked
    } else {
        ExchangeError::InvalidDocumentRead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_revocation_is_specific_to_the_protected_profile() {
        assert!(matches!(
            snapshot_revocation(PROTECTED_SHARE_PROFILE),
            ExchangeError::ShareRevoked
        ));
        assert!(matches!(
            snapshot_revocation(vault_protocol::ProfileId([1; 16])),
            ExchangeError::InvalidDocumentRead
        ));
    }
}
