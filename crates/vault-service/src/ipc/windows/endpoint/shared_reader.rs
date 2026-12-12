//! Deliver a verified shared snapshot through the pinned reader pipe.

use std::{
    io,
    num::NonZeroU32,
    time::{Duration, Instant},
};

use vault_core::storage::manifest::Name;
use vault_protocol::{Command, Operation, wire};

use super::{
    AsHandle, Coordinator, DispatchError, DocumentOperationError, Endpoint, Error, Zeroize,
    check_deadline, reader, send_reader_reply,
};
use super::{PendingResponse, write_pending_response};
use crate::coordinator::DocumentTarget;
use crate::sharing::{
    ExchangeError, SharedAdapterReadRequest, SharedDocumentClient, SharedDocumentMonitor,
};

impl Endpoint {
    pub(crate) fn bind_shared_reader_limit(&mut self, limit: NonZeroU32) {
        self.shared_reader_limit = Some(limit);
    }

    pub(crate) fn poll_shared_reader_control(
        &mut self,
        authority: &Coordinator,
        timeout: Duration,
        target: DocumentTarget,
    ) -> Result<bool, Error> {
        let result = self.poll_shared_control_inner(authority, timeout, target);
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pending = None;
            self.pipe.take();
        }
        result
    }

    fn poll_shared_control_inner(
        &mut self,
        authority: &Coordinator,
        timeout: Duration,
        target: DocumentTarget,
    ) -> Result<bool, Error> {
        if self
            .read_handle
            .as_ref()
            .is_none_or(|binding| !binding.delivered)
        {
            return Err(Error::InvalidInitialRequest);
        }
        let pipe = self.pipe.as_mut().ok_or(Error::Closed)?;
        if self.pending.is_none() {
            let Some(length) = pipe.try_read(&mut self.frame)? else {
                return Ok(false);
            };
            let frame = &self.frame[..length];
            let allowed = wire::decode_request(frame).is_ok_and(|request| match request.command {
                Command::Status => true,
                Command::SessionStatus { session } | Command::Lock { session } => {
                    session == target.session
                }
                Command::CheckAccess {
                    session,
                    vault,
                    resource,
                    operation,
                } => {
                    (session, vault, resource, operation)
                        == (
                            target.session,
                            target.vault,
                            target.resource,
                            Operation::View,
                        )
                }
            });
            if !allowed {
                return Err(Error::InvalidInitialRequest);
            }
            let bytes = self
                .peer
                .dispatch_received(authority, pipe.handle.as_handle(), frame)
                .map_err(Error::Dispatch)?;
            let deadline = Instant::now().checked_add(timeout).ok_or(Error::Deadline)?;
            self.pending = Some(PendingResponse { bytes, deadline });
        }
        write_pending_response(pipe, &mut self.pending)
    }

    /// Consume the authenticated initial reader request on this pipe.
    /// The service supplies a display name from trusted local metadata.
    /// The worker retains the monitor while it owns the isolated process.
    pub fn deliver_initial_shared_reader(
        &mut self,
        authority: &Coordinator,
        client: SharedDocumentClient,
        name: &Name,
        deadline: Instant,
    ) -> Result<SharedDocumentMonitor, Error> {
        let result = self.deliver_shared_reader(authority, client, name, deadline);
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pipe.take();
        }
        result
    }

    fn deliver_shared_reader(
        &mut self,
        authority: &Coordinator,
        client: SharedDocumentClient,
        name: &Name,
        deadline: Instant,
    ) -> Result<SharedDocumentMonitor, Error> {
        let length = self
            .initial_document_request
            .take()
            .ok_or(Error::InvalidInitialRequest)?;
        let profile_limit = self
            .shared_reader_limit
            .ok_or(Error::InvalidInitialRequest)?;
        let pipe = self.pipe.as_mut().ok_or(Error::Closed)?;
        let caller = self
            .peer
            .identify_received(pipe.handle.as_handle())
            .map_err(|error| Error::Dispatch(DispatchError::Peer(error)))?;
        let request = reader::decode_request(&self.frame[..length]).map_err(Error::Document)?;
        let binding = self
            .read_handle
            .as_mut()
            .ok_or(Error::InvalidInitialRequest)?;
        if binding.delivered {
            return Err(Error::InvalidInitialRequest);
        }
        let send = |message: &[u8]| {
            check_deadline(deadline)?;
            if pipe.try_write(message)? {
                Ok(())
            } else {
                Err(Error::Backpressure)
            }
        };
        let mut send = Some(send);
        let outcome = client.deliver_broker_document_to_adapter(
            authority,
            SharedAdapterReadRequest {
                receiver: &binding.target,
                session: request.session,
                caller,
                directory: &binding.directory,
                byte_limit: request.limit.min(profile_limit.get()),
                deadline,
            },
            |metadata, handle| {
                let write = send
                    .take()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
                send_reader_reply(
                    request,
                    Ok(reader::Ready {
                        version: metadata.version,
                        length: metadata.length,
                        handle: handle.value(),
                        name: name.as_str(),
                        access: request
                            .report_access
                            .then_some(vault_protocol::broker::Mode::View),
                    }),
                    write,
                )
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
            },
        );
        match outcome {
            Ok(monitor) => {
                binding.delivered = true;
                Ok(monitor)
            }
            Err(error) => {
                if let Some(send) = send {
                    let failure = match error {
                        ExchangeError::WrongDocumentScope
                        | ExchangeError::InvalidBrokerProof
                        | ExchangeError::Authority(_) => reader::Failure::Denied,
                        ExchangeError::Document(DocumentOperationError::TooLarge) => {
                            reader::Failure::TooLarge
                        }
                        _ => reader::Failure::Unavailable,
                    };
                    let _ = send_reader_reply(request, Err(failure), send);
                }
                Err(Error::SharedReader(error))
            }
        }
    }
}
