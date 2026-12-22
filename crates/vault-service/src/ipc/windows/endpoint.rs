//! One private local message endpoint per restricted launch. The broker
//! transfers the name to that launch only after this server owns the name.

use std::{
    fmt::Write as _,
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    ptr::null_mut,
    time::{Duration, Instant},
};

use vault_protocol::{
    Response, SessionId, Success,
    broker::{self as broker_protocol, Refusal, restore},
    database, document,
    document::{history_preview, history_restore, reader},
    folder,
    windows::{PIPE_CLIENT_ACCESS, PIPE_PREFIX},
    wire,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile},
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_NOWAIT, PIPE_READMODE_MESSAGE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    },
};

use super::{BoundPeer, DispatchError, Sid};
use crate::{
    coordinator::Coordinator,
    databases::{
        DispatchError as DatabaseError, postgres, sql_server, sqlite::approval::SessionDatabase,
    },
    documents::{
        DocumentError as DocumentOperationError, OpenError,
        endpoint::{
            AdapterReadRequest, AppPolicyLookup, Error as DocumentError, ExportSubmission,
            FileActionSubmission, HandoffSubmission, HistoryPreviewLookup,
            HistoryPreviewSubmission, RetentionSubmission, SessionDocument,
        },
        folder::{
            ChildDirectorySnapshot, FolderApplications, FolderChildren, FolderSubmission,
            SessionFolder,
        },
    },
    isolation::windows::AdapterReaderTarget,
    sessions::{ExecutionIdentity, RevokeReason},
    windows_security::Descriptor,
};
use zeroize::{Zeroize, Zeroizing};

pub mod broker;
pub(crate) mod companion;
pub(crate) mod desktop_helper;
pub(crate) mod explorer;
pub mod presence;
pub mod prompt;
mod shared_reader;

const KERNEL_BUFFER_BYTES: u32 = document::MAX_RESPONSE_BYTES as u32;
const LARGE_STORAGE_TIMEOUT: Duration = Duration::from_secs(15);
const EXTENDED_HANDLE_TIMEOUT: Duration = Duration::from_secs(45);
#[cfg(test)]
const RETRY: Duration = Duration::from_millis(2);

#[derive(Debug)]
pub enum Error {
    InvalidServiceSid,
    Entropy(getrandom::Error),
    Io(io::Error),
    Deadline,
    OversizedFrame,
    InvalidInitialRequest,
    EmptyFrame,
    PartialResponse,
    Closed,
    Dispatch(DispatchError),
    Document(document::Error),
    Database(wire::DecodeError),
    Backpressure,
    SharedReader(crate::sharing::ExchangeError),
    RequiredModuleUnavailable,
}

pub struct Endpoint {
    pipe: Option<Pipe>,
    name: String,
    peer: BoundPeer,
    pending: Option<PendingResponse>,
    frame: Zeroizing<Vec<u8>>,
    initial_document_request: Option<usize>,
    initial_module_check: Option<crate::isolation::windows::InitialModuleCheck>,
    read_handle: Option<ReadHandleBinding>,
    shared_reader_limit: Option<std::num::NonZeroU32>,
    database_label: Option<Zeroizing<String>>,
}

struct ReadHandleBinding {
    target: AdapterReaderTarget,
    directory: PathBuf,
    delivered: bool,
    mode: vault_protocol::broker::Mode,
    edit_base: Option<vault_protocol::VersionId>,
}

impl ReadHandleBinding {
    fn check_command(&self, command: &document::Command<'_>) -> Result<(), document::Failure> {
        use document::{Command, Failure};
        if matches!(command, Command::Handoff(_)) {
            return Ok(());
        }
        let base = self.edit_base.ok_or(Failure::AccessDenied)?;
        match command {
            Command::BeginSave { expected, .. } if *expected != base => Err(Failure::StaleVersion),
            Command::BeginSave { .. }
            | Command::SaveChunk { .. }
            | Command::CommitSave { .. }
            | Command::CancelSave { .. } => Ok(()),
            _ => Err(Failure::AccessDenied),
        }
    }
}

pub(crate) enum DocumentReadiness {
    Waiting,
    Ready,
    Locked,
}

struct DatabaseMessage<'a> {
    pipe: &'a mut Pipe,
    caller: ExecutionIdentity,
    bytes: &'a [u8],
    label: Option<&'a str>,
}

enum LocalContent<'a> {
    Document {
        worker: &'a mut SessionDocument,
        restore: &'a mut RestoreHandler<'a>,
        retention: &'a mut RetentionHandler<'a>,
        preview: &'a mut PreviewHandler<'a>,
        preview_profiles: &'a mut PreviewProfilesHandler<'a>,
        app_policy: &'a mut AppPolicyHandler<'a>,
        export: &'a mut ExportHandler<'a>,
    },
    Folder {
        worker: &'a mut SessionFolder,
        submit: &'a mut SelectionHandler<'a>,
        discover: &'a mut ApplicationsHandler<'a>,
        children: &'a mut ChildrenHandler<'a>,
    },
}

type SelectionHandler<'a> = dyn FnMut(FolderSubmission) -> Result<SessionId, folder::Failure> + 'a;
type ChildrenHandler<'a> =
    dyn FnMut(FolderChildren) -> Result<Option<ChildDirectorySnapshot>, folder::Failure> + 'a;
type RetentionHandler<'a> =
    dyn FnMut(RetentionSubmission) -> Result<document::retention::State, Refusal> + 'a;
type RestoreHandler<'a> = dyn FnMut(FileActionSubmission) -> Result<restore::State, Refusal> + 'a;
type PreviewHandler<'a> = dyn FnMut(HistoryPreviewSubmission) -> Result<SessionId, Refusal> + 'a;
type PreviewProfilesHandler<'a> =
    dyn FnMut(HistoryPreviewLookup) -> Result<broker_protocol::profiles::Page, Refusal> + 'a;
type AppPolicyHandler<'a> =
    dyn FnMut(AppPolicyLookup) -> Result<document::app_policy::Page, Refusal> + 'a;
type ExportHandler<'a> =
    dyn FnMut(ExportSubmission) -> Result<broker_protocol::export::Receipt, Refusal> + 'a;
type ApplicationsHandler<'a> = dyn FnMut(
        FolderApplications,
    ) -> Result<vault_protocol::broker::profiles::Page, vault_protocol::broker::Refusal>
    + 'a;

impl Endpoint {
    /// Create from the permanent service identity and a peer the trusted
    /// launcher has already pinned. The caller limits live worker count.
    pub fn create(service_sid: &str, peer: BoundPeer) -> Result<Self, Error> {
        let (name, pipe) = worker_pipe(service_sid, &peer, KERNEL_BUFFER_BYTES)?;
        Ok(Self {
            pipe: Some(pipe),
            name,
            peer,
            pending: None,
            frame: Zeroizing::new(vec![0; document::MAX_REQUEST_BYTES]),
            initial_document_request: None,
            initial_module_check: None,
            read_handle: None,
            shared_reader_limit: None,
            database_label: None,
        })
    }

    pub(crate) fn bind_initial_module_check(
        &mut self,
        check: crate::isolation::windows::InitialModuleCheck,
    ) {
        self.initial_module_check = Some(check);
    }

    pub(crate) fn bind_read_handle(
        &mut self,
        target: AdapterReaderTarget,
        directory: PathBuf,
        mode: vault_protocol::broker::Mode,
    ) {
        self.read_handle = Some(ReadHandleBinding {
            target,
            directory,
            delivered: false,
            mode,
            edit_base: None,
        });
    }

    pub(crate) fn opens_read_handle(&self) -> bool {
        self.read_handle.is_some()
    }

    pub(crate) fn bind_database_label(&mut self, label: &str) {
        self.database_label = Some(Zeroizing::new(label.to_owned()));
    }

    /// This address is a rendezvous value. The peer still authenticates the
    /// service and the endpoint still checks every request's caller token.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Buffer the first authenticated request until document activation.
    /// Keep this pipe exclusive to the worker so the token still refers to
    /// the same message when normal dispatch rechecks it.
    pub(crate) fn poll_document_readiness(
        &mut self,
        coordinator: &Coordinator,
        session: SessionId,
    ) -> Result<DocumentReadiness, Error> {
        let pipe = self.pipe.as_mut().ok_or(Error::Closed)?;
        if !pipe.try_connect()? {
            return Ok(DocumentReadiness::Waiting);
        }
        let Some(length) = pipe.try_read(&mut self.frame)? else {
            return Ok(DocumentReadiness::Waiting);
        };
        self.peer
            .identify_received(pipe.handle.as_handle())
            .map_err(|error| Error::Dispatch(DispatchError::Peer(error)))?;
        let frame = &self.frame[..length];
        let readiness = if reader::is_request(frame) {
            if self.read_handle.is_some()
                && reader::decode_request(frame).is_ok_and(|request| request.session == session)
            {
                Some(document::InitialRequest::Ready)
            } else {
                None
            }
        } else if self.read_handle.is_some() && document::is_document_request(frame) {
            None
        } else {
            document::initial_request(session, frame)
        };
        match readiness {
            Some(document::InitialRequest::Ready) => {
                if self
                    .initial_module_check
                    .take()
                    .is_some_and(|check| !check.verify())
                {
                    return Err(Error::RequiredModuleUnavailable);
                }
                self.initial_document_request = Some(length);
                Ok(DocumentReadiness::Ready)
            }
            Some(document::InitialRequest::Lock(id)) => {
                coordinator
                    .revoke(session, RevokeReason::UserLocked)
                    .map_err(|error| Error::Dispatch(DispatchError::Request(error)))?;
                let _ = pipe.try_write(&wire::encode_response(Response {
                    id,
                    outcome: Ok(Success::RevocationStarted),
                }));
                Ok(DocumentReadiness::Locked)
            }
            None => Err(Error::InvalidInitialRequest),
        }
    }

    /// Handle at most one request or queued response without waiting for data
    /// or output space. An idle connection remains available for the next tick.
    #[expect(
        clippy::too_many_arguments,
        reason = "the IPC poll boundary takes distinct authentication and request handlers"
    )]
    pub(crate) fn poll_one(
        &mut self,
        coordinator: &Coordinator,
        response_timeout: Duration,
        document: &mut SessionDocument,
        submit_handoff: impl FnOnce(HandoffSubmission) -> Result<(), document::Failure>,
        mut restore: impl FnMut(FileActionSubmission) -> Result<restore::State, Refusal>,
        mut retention: impl FnMut(RetentionSubmission) -> Result<document::retention::State, Refusal>,
        mut preview: impl FnMut(HistoryPreviewSubmission) -> Result<SessionId, Refusal>,
        mut preview_profiles: impl FnMut(
            HistoryPreviewLookup,
        ) -> Result<broker_protocol::profiles::Page, Refusal>,
        mut app_policy: impl FnMut(AppPolicyLookup) -> Result<document::app_policy::Page, Refusal>,
        mut export: impl FnMut(ExportSubmission) -> Result<broker_protocol::export::Receipt, Refusal>,
    ) -> Result<bool, Error> {
        document.expire_idle_transfers();
        self.poll_local(
            coordinator,
            response_timeout,
            LocalContent::Document {
                worker: document,
                restore: &mut restore,
                retention: &mut retention,
                preview: &mut preview,
                preview_profiles: &mut preview_profiles,
                app_policy: &mut app_policy,
                export: &mut export,
            },
            submit_handoff,
        )
    }

    /// Accept folder metadata and ordinary session control on the bound pipe.
    pub(crate) fn poll_folder(
        &mut self,
        coordinator: &Coordinator,
        response_timeout: Duration,
        folder: &mut SessionFolder,
        mut submit: impl FnMut(FolderSubmission) -> Result<SessionId, folder::Failure>,
        mut discover: impl FnMut(
            FolderApplications,
        ) -> Result<
            vault_protocol::broker::profiles::Page,
            vault_protocol::broker::Refusal,
        >,
        mut children: impl FnMut(
            FolderChildren,
        ) -> Result<Option<ChildDirectorySnapshot>, folder::Failure>,
    ) -> Result<bool, Error> {
        self.poll_local(
            coordinator,
            response_timeout,
            LocalContent::Folder {
                worker: folder,
                submit: &mut submit,
                discover: &mut discover,
                children: &mut children,
            },
            |_| Err(document::Failure::AccessDenied),
        )
    }

    fn poll_local(
        &mut self,
        coordinator: &Coordinator,
        response_timeout: Duration,
        content: LocalContent<'_>,
        submit_handoff: impl FnOnce(HandoffSubmission) -> Result<(), document::Failure>,
    ) -> Result<bool, Error> {
        let result = self.poll_inner(coordinator, response_timeout, content, submit_handoff);
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pipe = None;
            self.pending = None;
        }
        result
    }

    /// Handle one connector request on the pipe of the pinned process.
    /// Database replies are sent inside the gateway's authority check.
    pub(crate) fn poll_database(
        &mut self,
        coordinator: &Coordinator,
        database: &mut SessionDatabase,
    ) -> Result<bool, Error> {
        let result = self.poll_database_inner(coordinator, database);
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    fn poll_database_inner(
        &mut self,
        coordinator: &Coordinator,
        database: &mut SessionDatabase,
    ) -> Result<bool, Error> {
        let Some(DatabaseMessage {
            pipe,
            caller,
            bytes,
            label,
        }) = self.poll_database_message()?
        else {
            return Ok(false);
        };
        let mut gateway = database
            .gateway(coordinator, caller)
            .map_err(|_| Error::Closed)?;
        gateway
            .dispatch_with_label(bytes, label, |reply| write_database_reply(pipe, reply))
            .map_err(database_error)?;
        Ok(true)
    }

    pub(crate) async fn poll_postgres(
        &mut self,
        gateway: &mut postgres::Gateway<'_>,
    ) -> Result<bool, Error> {
        let result = self.poll_postgres_inner(gateway).await;
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    async fn poll_postgres_inner(
        &mut self,
        gateway: &mut postgres::Gateway<'_>,
    ) -> Result<bool, Error> {
        let Some(DatabaseMessage {
            pipe,
            caller,
            bytes,
            label,
        }) = self.poll_database_message()?
        else {
            return Ok(false);
        };
        gateway
            .dispatch_with_label(caller, bytes, label, |reply| {
                write_database_reply(pipe, reply)
            })
            .await
            .map_err(database_error)?;
        Ok(true)
    }

    pub(crate) fn poll_sql_server(
        &mut self,
        session: &mut sql_server::session::Session,
    ) -> Result<bool, Error> {
        let result = self.poll_sql_server_inner(session);
        self.frame.as_mut_slice().zeroize();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    fn poll_sql_server_inner(
        &mut self,
        session: &mut sql_server::session::Session,
    ) -> Result<bool, Error> {
        let Some(DatabaseMessage {
            pipe,
            caller,
            bytes,
            label,
        }) = self.poll_database_message()?
        else {
            return Ok(false);
        };
        session
            .dispatch(caller, bytes, label, |reply| {
                write_database_reply(pipe, reply)
            })
            .map_err(database_error)?;
        Ok(true)
    }

    fn poll_database_message(&mut self) -> Result<Option<DatabaseMessage<'_>>, Error> {
        let pipe = self.pipe.as_mut().ok_or(Error::Closed)?;
        if !pipe.try_connect()? {
            return Ok(None);
        }
        let Some(length) = pipe.try_read(&mut self.frame[..database::MAX_REQUEST_BYTES])? else {
            return Ok(None);
        };
        let caller = self
            .peer
            .identify_received(pipe.handle.as_handle())
            .map_err(|error| Error::Dispatch(DispatchError::Peer(error)))?;
        Ok(Some(DatabaseMessage {
            pipe,
            caller,
            bytes: &self.frame[..length],
            label: self.database_label.as_ref().map(|label| label.as_str()),
        }))
    }

    fn poll_inner(
        &mut self,
        coordinator: &Coordinator,
        timeout: Duration,
        content: LocalContent<'_>,
        submit_handoff: impl FnOnce(HandoffSubmission) -> Result<(), document::Failure>,
    ) -> Result<bool, Error> {
        let pipe = self.pipe.as_mut().ok_or(Error::Closed)?;
        if self.pending.is_none() {
            if !pipe.try_connect()? {
                return Ok(false);
            }
            let length = match self.initial_document_request.take() {
                Some(length) => length,
                None => match pipe.try_read(&mut self.frame)? {
                    Some(length) => length,
                    None => return Ok(false),
                },
            };
            let frame = &self.frame[..length];
            let reader_request = reader::is_request(frame);
            let timeout = match &content {
                LocalContent::Document { worker, .. }
                    if self.read_handle.is_some() && reader_request =>
                {
                    let extended = reader::decode_request(frame).is_ok_and(|request| {
                        worker.read_handle_limit(u64::from(request.limit))
                            > u64::from(document::MAX_SNAPSHOT_BYTES)
                    });
                    timeout.max(if extended {
                        EXTENDED_HANDLE_TIMEOUT
                    } else {
                        LARGE_STORAGE_TIMEOUT
                    })
                }
                LocalContent::Document { worker, .. }
                    if document::requests_large_snapshot(frame)
                        || worker.needs_save_commit_window(frame) =>
                {
                    timeout.max(LARGE_STORAGE_TIMEOUT)
                }
                _ => timeout,
            };
            let deadline = Instant::now().checked_add(timeout).ok_or(Error::Deadline)?;
            let folder_request = folder::is_folder_request(frame);
            let selecting = folder::selection::is_request(frame);
            let navigation_status = folder::selection::is_status_request(frame);
            let presentation = folder::selection::is_presentation(frame);
            let discovering = folder::applications::is_request(frame);
            let restoring = history_restore::is_request(frame);
            let retention_change = document::retention::is_request(frame);
            let previewing = history_preview::is_request(frame);
            let preview_profiles = history_preview::is_profile_request(frame);
            let preview_control = history_preview::is_control(frame);
            let policy_review = document::app_policy::is_request(frame);
            let exporting = document::export_request::is_request(frame);
            if folder_request
                || selecting
                || navigation_status
                || presentation
                || discovering
                || restoring
                || retention_change
                || previewing
                || preview_profiles
                || preview_control
                || policy_review
                || exporting
                || reader_request
                || document::is_document_request(frame)
            {
                let caller = self
                    .peer
                    .identify_received(pipe.handle.as_handle())
                    .map_err(|error| Error::Dispatch(DispatchError::Peer(error)))?;
                let send = |message: &[u8]| {
                    check_deadline(deadline)?;
                    if pipe.try_write(message)? {
                        Ok(())
                    } else {
                        Err(Error::Backpressure)
                    }
                };
                if reader_request {
                    let request = reader::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document { worker, .. } => {
                            deliver_read_handle(
                                coordinator,
                                worker,
                                self.read_handle.as_mut(),
                                request,
                                caller,
                                deadline,
                                send,
                            )?;
                        }
                        _ => send_reader_reply(request, Err(reader::Failure::Denied), send)?,
                    }
                    return Ok(true);
                }
                if let Some(binding) = self.read_handle.as_mut()
                    && document::is_document_request(frame)
                {
                    let request = document::decode_request(frame).map_err(Error::Document)?;
                    let LocalContent::Document { worker, .. } = content else {
                        return Err(Error::InvalidInitialRequest);
                    };
                    if let Err(failure) = binding.check_command(&request.command) {
                        let reply = document::Response {
                            id: request.id,
                            outcome: Err(failure),
                        };
                        let mut message = [0; wire::RESPONSE_BYTES];
                        let used = document::encode_response(&reply, &mut message)
                            .map_err(Error::Document)?;
                        send(&message[..used])?;
                        return Ok(true);
                    }
                    let commits = matches!(request.command, document::Command::CommitSave { .. });
                    let target = worker.target();
                    worker
                        .dispatch_with_handoff(
                            coordinator,
                            caller,
                            frame,
                            Some(deadline),
                            submit_handoff,
                            |message| {
                                if commits {
                                    let response = document::decode_response(&request, message)
                                        .map_err(Error::Document)?;
                                    if let Ok(document::Success::Saved { version }) =
                                        response.outcome
                                    {
                                        // The adapter supplied the full bytes. A successful
                                        // version receipt makes those bytes eligible for handoff.
                                        coordinator
                                            .deliver_document(caller, target, version, true, || {
                                                send(message)
                                            })
                                            .map_err(|_| Error::Closed)??;
                                        binding.edit_base = Some(version);
                                        return Ok(());
                                    }
                                }
                                send(message)
                            },
                        )
                        .map_err(local_content_error)?;
                    return Ok(true);
                }
                if selecting {
                    match content {
                        LocalContent::Folder { worker, submit, .. } => worker
                            .dispatch_selection(coordinator, caller, frame, submit, send)
                            .map_err(local_content_error)?,
                        LocalContent::Document { .. } => {
                            let command = folder::selection::decode_command(frame)
                                .map_err(Error::Document)?;
                            send(&folder::selection::encode_reply(
                                command.id(),
                                Err(folder::Failure::AccessDenied),
                            ))?;
                        }
                    }
                    return Ok(true);
                }
                if presentation {
                    let request =
                        folder::selection::decode_presentation(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Folder { worker, .. } => worker
                            .dispatch_presentation(coordinator, caller, request, send)
                            .map_err(local_content_error)?,
                        LocalContent::Document { .. } => send(&folder::selection::encode_reply(
                            request.id,
                            Err(folder::Failure::AccessDenied),
                        ))?,
                    }
                    return Ok(true);
                }
                if navigation_status {
                    let request =
                        folder::selection::decode_status_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Folder { worker, .. } => worker
                            .dispatch_navigation_status(coordinator, caller, request, false, send)
                            .map_err(local_content_error)?,
                        LocalContent::Document { .. } => {
                            let (frame, used) = request.encode_reply(Err(Refusal::Denied));
                            send(&frame[..used])?;
                        }
                    }
                    return Ok(true);
                }
                if discovering {
                    match content {
                        LocalContent::Folder {
                            worker, discover, ..
                        } => worker
                            .dispatch_applications(coordinator, caller, frame, discover, send)
                            .map_err(local_content_error)?,
                        LocalContent::Document { .. } => {
                            let (request, _) = folder::applications::decode_discovery(frame)
                                .map_err(Error::Document)?;
                            send(&folder::applications::encode_reply(
                                request.id,
                                Err(vault_protocol::broker::Refusal::Denied),
                            ))?;
                        }
                    }
                    return Ok(true);
                }
                if restoring {
                    let request =
                        history_restore::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document {
                            worker, restore, ..
                        } => worker
                            .dispatch_history_restore(coordinator, caller, request, restore, send)
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            send(&restore::encode_reply(request.id, Err(Refusal::Denied)))?;
                        }
                    }
                    return Ok(true);
                }
                if retention_change {
                    let request =
                        document::retention::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document {
                            worker, retention, ..
                        } => worker
                            .dispatch_retention_change(
                                coordinator,
                                caller,
                                request,
                                retention,
                                send,
                            )
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            send(&document::retention::encode_reply(
                                request.id,
                                Err(Refusal::Denied),
                            ))?;
                        }
                    }
                    return Ok(true);
                }
                if previewing {
                    let request =
                        history_preview::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document {
                            worker, preview, ..
                        } => worker
                            .dispatch_history_preview(coordinator, caller, request, preview, send)
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            send(&history_preview::encode_reply(broker_protocol::Reply {
                                id: request.id,
                                outcome: Err(Refusal::Denied),
                            }))?;
                        }
                    }
                    return Ok(true);
                }
                if preview_profiles {
                    let request =
                        history_preview::decode_profile_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document {
                            worker,
                            preview_profiles,
                            ..
                        } => worker
                            .dispatch_history_profiles(
                                coordinator,
                                caller,
                                request,
                                preview_profiles,
                                send,
                            )
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            send(&history_preview::encode_profile_reply(
                                request.id,
                                Err(Refusal::Denied),
                            ))?
                        }
                    }
                    return Ok(true);
                }
                if exporting {
                    let request =
                        document::export_request::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document { worker, export, .. } => worker
                            .dispatch_export_request(coordinator, caller, request, export, send)
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            send(&broker_protocol::export::encode_reply(
                                request.id,
                                Err(Refusal::Denied),
                            ))?
                        }
                    }
                    return Ok(true);
                }
                if policy_review {
                    let request =
                        document::app_policy::decode_request(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document {
                            worker, app_policy, ..
                        } => worker
                            .dispatch_app_policy(coordinator, caller, request, app_policy, send)
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => {
                            let mut reply = [0; document::app_policy::REPLY_BYTES];
                            let len = document::app_policy::encode_reply(
                                request,
                                Err(Refusal::Denied),
                                &mut reply,
                            )
                            .map_err(Error::Document)?;
                            send(&reply[..len])?;
                        }
                    }
                    return Ok(true);
                }
                if preview_control {
                    let request =
                        history_preview::decode_control(frame).map_err(Error::Document)?;
                    match content {
                        LocalContent::Document { worker, .. } => worker
                            .dispatch_history_preview_control(coordinator, caller, request, send)
                            .map_err(local_content_error)?,
                        LocalContent::Folder { .. } => send(&history_preview::encode_state(
                            request.id,
                            Err(Refusal::Denied),
                        ))?,
                    }
                    return Ok(true);
                }
                match (folder_request, content) {
                    (
                        true,
                        LocalContent::Folder {
                            worker, children, ..
                        },
                    ) => worker
                        .dispatch_with_children(coordinator, caller, frame, children, send)
                        .map_err(local_content_error)?,
                    (false, LocalContent::Document { worker, .. }) => worker
                        .dispatch_with_handoff(
                            coordinator,
                            caller,
                            frame,
                            Some(deadline),
                            submit_handoff,
                            send,
                        )
                        .map_err(local_content_error)?,
                    (true, LocalContent::Document { .. }) => {
                        let request = folder::decode_request(frame).map_err(Error::Document)?;
                        let mut message = [0; wire::RESPONSE_BYTES];
                        let used = folder::encode_reply(
                            request,
                            Err(folder::Failure::AccessDenied),
                            &mut message,
                        )
                        .map_err(Error::Document)?;
                        send(&message[..used])?;
                    }
                    (false, _) => {
                        let request = document::decode_request(frame).map_err(Error::Document)?;
                        let response = document::Response {
                            id: request.id,
                            outcome: Err(document::Failure::AccessDenied),
                        };
                        let mut message = [0; wire::RESPONSE_BYTES];
                        let used = document::encode_response(&response, &mut message)
                            .map_err(Error::Document)?;
                        send(&message[..used])?;
                    }
                }
                // Protected replies must be delivered in the authority callback.
                // Never retain a plaintext reply across worker polls.
                return Ok(true);
            }
            // Keep exclusive ownership from the complete read through native
            // token capture. No other read can change message identity.
            let bytes = self
                .peer
                .dispatch_received(coordinator, pipe.handle.as_handle(), frame)
                .map_err(Error::Dispatch)?;
            self.pending = Some(PendingResponse { bytes, deadline });
        }
        write_pending_response(pipe, &mut self.pending)
    }
}

fn write_pending_response(
    pipe: &mut Pipe,
    pending: &mut Option<PendingResponse>,
) -> Result<bool, Error> {
    let response = pending.as_ref().ok_or(Error::Closed)?;
    check_deadline(response.deadline)?;
    if pipe.try_write(&response.bytes)? {
        *pending = None;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn local_content_error(error: DocumentError<Error>) -> Error {
    match error {
        DocumentError::Frame(error) => Error::Document(error),
        DocumentError::Delivery(error) => error,
    }
}

fn deliver_read_handle(
    authority: &Coordinator,
    worker: &SessionDocument,
    binding: Option<&mut ReadHandleBinding>,
    request: reader::Request,
    caller: ExecutionIdentity,
    deadline: Instant,
    send: impl FnOnce(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let Some(binding) = binding else {
        return send_reader_reply(request, Err(reader::Failure::Denied), send);
    };
    if binding.delivered || request.session != worker.target().session {
        return send_reader_reply(request, Err(reader::Failure::Denied), send);
    }
    let version = match worker.adapter_read_version(authority, caller) {
        Ok(version) => version,
        Err(error) => {
            error.revoke_on_open_failure(authority, worker.target());
            return send_reader_reply(request, Err(reader_failure(error)), send);
        }
    };
    use vault_protocol::broker::Mode;

    let editable = binding.mode == Mode::Edit
        && authority
            .authorize_edit_version(caller, worker.target(), version)
            .is_ok();
    let mut send = Some(send);
    let result = worker.open_for_adapter_handle(
        authority,
        caller,
        AdapterReadRequest {
            receiver: &binding.target,
            directory: &binding.directory,
            version,
            byte_limit: u64::from(request.limit),
            deadline,
        },
        |metadata, handle| {
            let ready = reader::Ready {
                version: metadata.version,
                length: metadata.length as u32,
                handle: handle.value(),
                name: metadata.name,
                access: request.report_access.then_some(if editable {
                    Mode::Edit
                } else {
                    Mode::View
                }),
            };
            let write = send
                .take()
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            send_reader_reply(request, Ok(ready), write).map_err(|error| match error {
                Error::Deadline => io::ErrorKind::TimedOut.into(),
                _ => io::ErrorKind::BrokenPipe.into(),
            })
        },
    );
    match result {
        Ok(()) => {
            binding.delivered = true;
            if editable {
                binding.edit_base = Some(version);
            }
            Ok(())
        }
        Err(error) => {
            let write = send.ok_or(Error::Closed)?;
            let failure = match error {
                OpenError::Document(error) => {
                    error.revoke_on_open_failure(authority, worker.target());
                    reader_failure(error)
                }
                OpenError::Delivery(_) => reader::Failure::Unavailable,
            };
            send_reader_reply(request, Err(failure), write)
        }
    }
}

fn reader_failure(error: DocumentOperationError) -> reader::Failure {
    match error {
        DocumentOperationError::Authority(_) | DocumentOperationError::WrongVault => {
            reader::Failure::Denied
        }
        DocumentOperationError::TooLarge => reader::Failure::TooLarge,
        _ => reader::Failure::Unavailable,
    }
}

fn send_reader_reply(
    request: reader::Request,
    outcome: Result<reader::Ready<'_>, reader::Failure>,
    send: impl FnOnce(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut frame = Zeroizing::new([0; reader::REPLY_BYTES]);
    let used = reader::encode_reply(request, outcome, &mut frame[..]).map_err(Error::Document)?;
    send(&frame[..used])
}

fn write_database_reply(pipe: &mut Pipe, message: &[u8]) -> Result<(), Error> {
    if pipe.try_write(message)? {
        Ok(())
    } else {
        Err(Error::Backpressure)
    }
}

fn database_error(error: DatabaseError<Error>) -> Error {
    match error {
        DatabaseError::Frame(error) => Error::Database(error),
        DatabaseError::Delivery(error) => error,
    }
}

struct PendingResponse {
    bytes: [u8; wire::RESPONSE_BYTES],
    deadline: Instant,
}

struct Pipe {
    handle: OwnedHandle,
    connected: bool,
}

impl Pipe {
    fn create(name: &str, descriptor: &Descriptor, buffer_bytes: u32) -> Result<Self, Error> {
        Self::create_instance(name, descriptor, buffer_bytes, 1, true)
    }

    fn create_instance(
        name: &str,
        descriptor: &Descriptor,
        buffer_bytes: u32,
        instances: u32,
        first: bool,
    ) -> Result<Self, Error> {
        let name = wide(name);
        let attributes = descriptor.attributes();
        // SAFETY: the terminated path and descriptor stay live until Windows
        // returns. The synchronous handle uses message mode and PIPE_NOWAIT.
        let raw = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX
                    | if first {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_REJECT_REMOTE_CLIENTS
                    | PIPE_NOWAIT,
                instances,
                buffer_bytes,
                buffer_bytes,
                0,
                &attributes,
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: successful CreateNamedPipeW returns a new owned handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self {
            handle,
            connected: false,
        })
    }

    fn try_connect(&mut self) -> Result<bool, Error> {
        if self.connected {
            return Ok(true);
        }
        // SAFETY: this is a live nonblocking synchronous server pipe.
        let ok = unsafe { ConnectNamedPipe(self.handle.as_raw_handle(), null_mut()) };
        if ok != 0 {
            // In PIPE_NOWAIT mode this reports that a recycled instance
            // became available, before a new client has connected.
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == ERROR_PIPE_CONNECTED as i32 => {
                self.connected = true;
                Ok(true)
            }
            Some(code) if code == ERROR_PIPE_LISTENING as i32 => Ok(false),
            _ => Err(Error::Io(error)),
        }
    }

    fn try_read(&self, frame: &mut [u8]) -> Result<Option<usize>, Error> {
        let mut length = 0;
        // SAFETY: synchronous nonblocking I/O retains no buffer pointers.
        let ok = unsafe {
            ReadFile(
                self.handle.as_raw_handle(),
                frame.as_mut_ptr(),
                frame.len() as u32,
                &mut length,
                null_mut(),
            )
        };
        if ok != 0 {
            return match length as usize {
                0 => Err(Error::EmptyFrame),
                n if n <= frame.len() => Ok(Some(n)),
                _ => Err(Error::OversizedFrame),
            };
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == ERROR_MORE_DATA as i32 => Err(Error::OversizedFrame),
            Some(code) if code == ERROR_NO_DATA as i32 || code == ERROR_PIPE_LISTENING as i32 => {
                Ok(None)
            }
            _ => Err(Error::Io(error)),
        }
    }

    fn try_write(&self, response: &[u8]) -> Result<bool, Error> {
        let mut written = 0;
        // SAFETY: synchronous nonblocking I/O retains no buffer pointers.
        let ok = unsafe {
            WriteFile(
                self.handle.as_raw_handle(),
                response.as_ptr(),
                response.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        match written as usize {
            n if n == response.len() => Ok(true),
            0 => Ok(false),
            _ => Err(Error::PartialResponse),
        }
    }

    #[cfg(test)]
    fn connect(&mut self, deadline: Instant) -> Result<(), Error> {
        loop {
            check_deadline(deadline)?;
            if self.try_connect()? {
                return Ok(());
            }
            wait(deadline)?;
        }
    }

    #[cfg(test)]
    fn read(
        &self,
        frame: &mut [u8; wire::MAX_REQUEST_BYTES],
        deadline: Instant,
    ) -> Result<usize, Error> {
        loop {
            check_deadline(deadline)?;
            if let Some(n) = self.try_read(frame)? {
                return Ok(n);
            }
            wait(deadline)?;
        }
    }

    #[cfg(test)]
    fn write(&self, response: &[u8], deadline: Instant) -> Result<(), Error> {
        loop {
            check_deadline(deadline)?;
            if self.try_write(response)? {
                return Ok(());
            }
            wait(deadline)?;
        }
    }
}

fn pipe_descriptor(
    service_sid: &str,
    user: &Sid,
    app_container: Option<&Sid>,
) -> Result<Descriptor, Error> {
    let Some(suffix) = service_sid.strip_prefix("S-1-") else {
        return Err(Error::InvalidServiceSid);
    };
    // Only a numeric SID can enter the SDDL template. Let Windows validate the
    // authority and subauthority limits.
    if service_sid.len() > 184
        || suffix
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(Error::InvalidServiceSid);
    }
    let user = user.to_sddl();
    let (container_ace, label) = match app_container {
        Some(sid) => (
            format!("(A;;{PIPE_CLIENT_ACCESS:#010x};;;{})", sid.to_sddl()),
            "LW",
        ),
        None => (String::new(), "ME"),
    };
    Descriptor::parse(&format!(
        "O:{service_sid}D:P(A;;GA;;;{service_sid})(A;;{PIPE_CLIENT_ACCESS:#010x};;;{user}){container_ace}S:(ML;;NW;;;{label})"
    )).map_err(Error::Io)
}

fn fresh_name() -> Result<String, Error> {
    let mut name = String::from(PIPE_PREFIX);
    let mut entropy = [0; 16];
    getrandom::fill(&mut entropy).map_err(Error::Entropy)?;
    for byte in entropy {
        // Writing to String cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    Ok(name)
}

fn worker_pipe(service_sid: &str, peer: &BoundPeer, bytes: u32) -> Result<(String, Pipe), Error> {
    let name = fresh_name()?;
    let descriptor = pipe_descriptor(
        service_sid,
        &peer.expected.user,
        peer.expected.app_container.as_ref(),
    )?;
    let pipe = Pipe::create(&name, &descriptor, bytes)?;
    Ok((name, pipe))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check_deadline(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Deadline)
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn wait(deadline: Instant) -> Result<(), Error> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?;
    std::thread::sleep(remaining.min(RETRY));
    Ok(())
}

fn last_error() -> Error {
    Error::Io(io::Error::last_os_error())
}

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn office_fixture_launch() -> super::LaunchIdentity {
    let Ok(name) = std::env::var("MEXASAFE_OFFICE_FIXTURE_PIPE") else {
        return super::LaunchIdentity::active_console_fixture()
            .expect("capture the disposable console launch");
    };
    let nonce = name
        .strip_prefix(r"\\.\pipe\Mexasafe.OfficeFixture.")
        .expect("disposable Office fixture pipe");
    assert!(nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let user = std::env::var("MEXASAFE_OFFICE_FIXTURE_USER").expect("fixture operator SID");
    let suffix = user.strip_prefix("S-1-").expect("numeric operator SID");
    assert!(
        user.len() <= 184
            && suffix
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    );
    let owner = super::service_user_sid().expect("disposable service SID");
    let descriptor = Descriptor::parse(&format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;{PIPE_CLIENT_ACCESS:#010x};;;{user})"
    ))
    .expect("fixture pipe descriptor");
    let mut pipe = Pipe::create(&name, &descriptor, 256).expect("create disposable fixture pipe");
    let deadline = Instant::now() + Duration::from_secs(15);
    pipe.connect(deadline)
        .expect("connect the fixture operator");
    let mut frame = [0; wire::MAX_REQUEST_BYTES];
    let used = pipe.read(&mut frame, deadline).expect("fixture request");
    assert_eq!(&frame[..used], b"office-fixture");
    let launch = super::LaunchIdentity::capture_received(
        pipe.handle.as_handle(),
        vault_protocol::ProfileId([2; 16]),
        |sid| (sid == user).then_some(vault_core::policy::PrincipalId([1; 16])),
    )
    .expect("capture the fixture operator token");
    pipe.write(b"accepted", deadline)
        .expect("fixture acknowledgment");
    launch
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::windows::{
        LaunchIdentity, SidClass, fixed_token_info, process_token, read_sid, token_logon,
    };
    use vault_core::policy::PrincipalId;
    use vault_protocol::ProfileId;
    use windows_sys::Win32::{
        Security::TokenSessionId,
        Storage::FileSystem::{
            CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, OPEN_EXISTING, SECURITY_IDENTIFICATION,
            SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT,
        },
        System::Threading::GetCurrentProcess,
    };

    fn test_pipe() -> (String, Pipe) {
        // SAFETY: the pseudo handle designates this process and is not owned.
        let process = unsafe { GetCurrentProcess() };
        let token = process_token(process).unwrap();
        let user = read_sid(token.as_handle(), SidClass::User).unwrap();
        let descriptor = pipe_descriptor(&user.to_sddl(), &user, Some(&user)).unwrap();
        let name = fresh_name().unwrap();
        let pipe = Pipe::create(&name, &descriptor, KERNEL_BUFFER_BYTES).unwrap();
        (name, pipe)
    }

    fn broker_request(level: FILE_FLAGS_AND_ATTRIBUTES) -> (Pipe, OwnedHandle) {
        let (name, mut server) = test_pipe();
        let client = write_test_message(&name, level, b"Q");
        let deadline = Instant::now() + Duration::from_secs(1);
        server.connect(deadline).unwrap();
        assert_eq!(
            server
                .read(&mut [0; wire::MAX_REQUEST_BYTES], deadline)
                .unwrap(),
            1
        );
        (server, client)
    }

    fn write_test_message(
        name: &str,
        level: FILE_FLAGS_AND_ATTRIBUTES,
        frame: &[u8],
    ) -> OwnedHandle {
        let name = wide(name);
        // SAFETY: the pipe name stays live and the returned handle is owned.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                PIPE_CLIENT_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | level,
                null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: successful CreateFileW transfers ownership.
        let client = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut written = 0;
        // SAFETY: synchronous write holds the handle and buffer live.
        let ok = unsafe {
            WriteFile(
                client.as_raw_handle(),
                frame.as_ptr(),
                frame.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(written as usize, frame.len());
        client
    }

    #[test]
    #[ignore = "requires a native Windows interactive desktop and a test binary on a fixed local volume"]
    fn unrestricted_instance_of_the_same_image_cannot_open_the_protected_endpoint() {
        use crate::{
            ipc::windows::{Error as PeerError, service_user_sid},
            isolation::windows::suspended_peer_fixture,
            windows_security::pin_application_image,
        };
        use vault_protocol::RequestId;
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        let executable = std::env::current_exe().unwrap();
        let image = pin_application_image(&executable, None).unwrap();
        let (_fixture, process) = suspended_peer_fixture(&executable);
        assert!(image.matches_process(process.as_handle()).unwrap());
        // SAFETY: the current PID identifies the live test runner.
        let current =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, GetCurrentProcessId()) };
        assert!(!current.is_null());
        // SAFETY: the successful OpenProcess call transferred ownership.
        let current = unsafe { OwnedHandle::from_raw_handle(current) };
        assert!(image.matches_process(current.as_handle()).unwrap());

        let token = process_token(process.as_raw_handle()).unwrap();
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: token_logon(&token).unwrap(),
            windows_session: fixed_token_info(&token, TokenSessionId).unwrap(),
            process_instance: [2; 16],
            profile: ProfileId([3; 16]),
        };
        let session = SessionId([4; 16]);
        let target = AdapterReaderTarget::fixture(process.try_clone().unwrap(), session, caller);
        let peer = BoundPeer::pin(process, caller, false).unwrap();
        let mut endpoint = Endpoint::create(&service_user_sid().unwrap(), peer).unwrap();
        endpoint.bind_read_handle(
            target,
            std::env::temp_dir(),
            vault_protocol::broker::Mode::View,
        );

        let mut frame = [0; reader::REQUEST_BYTES];
        let used = reader::Request {
            id: RequestId([5; 16]),
            session,
            limit: 64,
            report_access: false,
        }
        .encode(&mut frame)
        .unwrap();
        let _client = write_test_message(endpoint.name(), SECURITY_IDENTIFICATION, &frame[..used]);
        let authority = Coordinator::new([6; 8], 1, Vec::new());
        assert!(matches!(
            endpoint.poll_document_readiness(&authority, session),
            Err(Error::Dispatch(DispatchError::Peer(PeerError::WrongPeer)))
        ));
        assert!(endpoint.initial_document_request.is_none());
    }

    #[test]
    fn identification_only_broker_client_cannot_supply_a_launch_token() {
        let (server, _client) = broker_request(SECURITY_IDENTIFICATION);
        let result =
            LaunchIdentity::capture_received(server.handle.as_handle(), ProfileId([1; 16]), |_| {
                panic!("account resolution requires an impersonation token")
            });
        assert!(result.is_err());
    }

    #[test]
    #[ignore = "requires a standard user in an interactive Windows session"]
    fn interactive_broker_token_preserves_native_logon_and_session() {
        use crate::ipc::windows::{Error as PeerError, require_unimpersonated, thread_token};
        use windows_sys::Win32::Security::TOKEN_QUERY;

        let (server, _client) = broker_request(SECURITY_IMPERSONATION);
        // SAFETY: GetCurrentProcess returns a valid, borrowed pseudo handle.
        let token = process_token(unsafe { GetCurrentProcess() }).unwrap();
        let expected_sid = read_sid(token.as_handle(), SidClass::User)
            .unwrap()
            .to_sddl();
        let principal = PrincipalId([1; 16]);
        let profile = ProfileId([2; 16]);
        let launch = LaunchIdentity::capture_received(server.handle.as_handle(), profile, |sid| {
            (sid == expected_sid).then_some(principal)
        })
        .unwrap();
        let execution = launch.execution();
        assert_eq!(execution.principal, principal);
        assert_eq!(execution.profile, profile);
        assert_eq!(execution.logon, token_logon(&token).unwrap());
        assert_eq!(
            execution.windows_session,
            fixed_token_info::<u32>(&token, TokenSessionId).unwrap()
        );
        let result = launch.with_operator(|| {
            let effective = thread_token(TOKEN_QUERY).unwrap();
            assert_eq!(token_logon(&effective).unwrap(), execution.logon);
            assert_eq!(
                read_sid(effective.as_handle(), SidClass::User)
                    .unwrap()
                    .to_sddl(),
                expected_sid
            );
            assert!(matches!(
                launch.with_operator(|| ()),
                Err(PeerError::AlreadyImpersonating)
            ));
            Err::<(), _>("synthetic operation failure")
        });
        assert_eq!(result.unwrap(), Err("synthetic operation failure"));
        require_unimpersonated().unwrap();
    }

    #[test]
    #[ignore = "requires the disposable domain Kerberos host and an interactive Windows user"]
    fn broker_recipient_uses_the_captured_token_for_shared_kerberos() {
        use crate::{
            ipc::windows::require_unimpersonated,
            sharing::{HostTrust, kerberos},
        };
        use sha2::{Digest, Sha256};
        use std::{env, fs, net::SocketAddr};

        let setting = |key| env::var(key).unwrap_or_else(|_| panic!("Set {key}"));
        let (pipe, _client) = broker_request(SECURITY_IMPERSONATION);
        let launch =
            LaunchIdentity::capture_received(pipe.handle.as_handle(), ProfileId([1; 16]), |_| {
                Some(PrincipalId([2; 16]))
            })
            .unwrap();
        let anchor = fs::read(setting("MEXASAFE_KERBEROS_CA_DER")).unwrap();
        let certificate = fs::read(setting("MEXASAFE_KERBEROS_HOST_DER")).unwrap();
        let trust = HostTrust::new(
            setting("MEXASAFE_KERBEROS_HOST_NAME"),
            &anchor,
            Sha256::digest(certificate).into(),
        )
        .unwrap();
        let address = setting("MEXASAFE_KERBEROS_ADDRESS")
            .parse::<SocketAddr>()
            .unwrap();
        let connection = trust.connect(address).unwrap();
        let outcome = kerberos::authenticate_broker_vault(
            connection,
            vault_protocol::VaultId([1; 16]),
            &setting("MEXASAFE_KERBEROS_SPN"),
            &launch,
        );
        require_unimpersonated().unwrap();
        assert!(
            outcome.is_ok(),
            "broker Kerberos failed: {:?}",
            outcome.err()
        );
    }

    #[test]
    fn listening_without_a_client_reaches_the_deadline() {
        let (_name, mut pipe) = test_pipe();
        let deadline = Instant::now() + Duration::from_millis(30);
        let result = pipe
            .connect(deadline)
            .and_then(|()| pipe.read(&mut [0; wire::MAX_REQUEST_BYTES], deadline));
        assert!(matches!(result, Err(Error::Deadline)));
    }

    #[test]
    fn message_over_wire_limit_is_rejected_as_one_frame() {
        let (name, mut pipe) = test_pipe();
        let name = wide(&name);
        // SAFETY: the terminated name remains live during the API call.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                PIPE_CLIENT_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: the client handle is valid and uniquely owned.
        let client = unsafe { OwnedHandle::from_raw_handle(raw) };
        let message = [1; wire::MAX_REQUEST_BYTES + 1];
        let mut written = 0;
        // SAFETY: synchronous write with a live handle and fixed-size buffer.
        let ok = unsafe {
            WriteFile(
                client.as_raw_handle(),
                message.as_ptr(),
                message.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(written as usize, message.len());
        let deadline = Instant::now() + Duration::from_secs(1);
        pipe.connect(deadline).unwrap();
        assert!(matches!(
            pipe.read(&mut [0; wire::MAX_REQUEST_BYTES], deadline),
            Err(Error::OversizedFrame)
        ));
    }

    #[test]
    fn pinned_client_exchanges_one_message_and_closes_on_wrong_correlation() {
        use vault_protocol::{
            Command, PROTOCOL_VERSION, Request, RequestId, Response, Success,
            windows::{Client, Error as ClientError},
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        };

        let (name, mut server) = test_pipe();
        // SAFETY: request a separate owned limited handle to the loopback
        // server process. A production client receives this from its launcher.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!raw.is_null());
        // SAFETY: OpenProcess produced a valid, solely owned handle.
        let service = unsafe { OwnedHandle::from_raw_handle(raw) };
        let deadline = Instant::now() + Duration::from_secs(5);
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                server.connect(deadline).unwrap();
                for expected in [true, false] {
                    let mut frame = [0; wire::MAX_REQUEST_BYTES];
                    let length = server.read(&mut frame, deadline).unwrap();
                    let request = wire::decode_request(&frame[..length]).unwrap();
                    assert_eq!(request.command, Command::Status);
                    let id = if expected {
                        request.id
                    } else {
                        RequestId([99; 16])
                    };
                    let response = wire::encode_response(Response {
                        id,
                        outcome: Ok(Success::ServiceResponding),
                    });
                    server.write(&response, deadline).unwrap();
                }
                // Return the server handle to keep it alive while the client reads.
                server
            });
            let mut client = Client::connect(&name, service, deadline).unwrap();
            let request = |id| Request {
                version: PROTOCOL_VERSION,
                id: RequestId([id; 16]),
                command: Command::Status,
            };
            assert_eq!(
                client.call(&request(1), deadline).unwrap().outcome,
                Ok(Success::ServiceResponding)
            );
            assert!(matches!(
                client.call(&request(2), deadline),
                Err(ClientError::WrongResponse)
            ));
            assert!(matches!(
                client.call(&request(3), deadline),
                Err(ClientError::Closed)
            ));
            let _server = worker.join().unwrap();
        });
    }

    #[test]
    fn pinned_client_receives_a_bounded_document_message() {
        use vault_protocol::{RequestId, SessionId, VersionId, windows::Client};
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        };
        let (name, mut server) = test_pipe();
        // SAFETY: create a separate owned handle to the loopback server.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!raw.is_null());
        // SAFETY: OpenProcess returned an independent valid handle.
        let service = unsafe { OwnedHandle::from_raw_handle(raw) };
        let deadline = Instant::now() + Duration::from_secs(5);
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                server.connect(deadline).unwrap();
                let mut frame = [0; wire::MAX_REQUEST_BYTES];
                let used = server.read(&mut frame, deadline).unwrap();
                let request = document::decode_request(&frame[..used]).unwrap();
                let content = vec![42; document::MAX_CONTENT_BYTES];
                let reply = document::Response {
                    id: request.id,
                    outcome: Ok(document::Success::Opened {
                        version: VersionId([7; 16]),
                        editable: true,
                        name: "synthetic",
                        bytes: &content,
                    }),
                };
                let mut payload = vec![0; document::MAX_RESPONSE_BYTES];
                let used = document::encode_response(&reply, &mut payload).unwrap();
                server.write(&payload[..used], deadline).unwrap();
                server
            });
            let mut client = Client::connect(&name, service, deadline).unwrap();
            let request = document::Request {
                id: RequestId([3; 16]),
                session: SessionId([4; 16]),
                command: document::Command::Open {
                    limit: document::MAX_CONTENT_BYTES as u32,
                },
            };
            client
                .call_document(&request, deadline, |reply| {
                    let Ok(document::Success::Opened {
                        version,
                        name,
                        bytes,
                        ..
                    }) = reply.outcome
                    else {
                        panic!("missing document");
                    };
                    assert_eq!(version, VersionId([7; 16]));
                    assert_eq!(name, "synthetic");
                    assert_eq!(bytes.len(), document::MAX_CONTENT_BYTES);
                    assert!(bytes.iter().all(|byte| *byte == 42));
                })
                .unwrap();
            let _server = worker.join().unwrap();
        });
    }

    const SYNTHETIC_ADAPTER_BYTES: &[u8] = b"synthetic read-handle data";
    const SAVED_ADAPTER_BYTES: &[u8] = b"saved through the protected write-back pipe\0\xff";

    #[test]
    #[ignore = "spawned by the isolated read-handle test"]
    fn isolated_read_handle_fixture_child() {
        use std::io::{Read, Write};
        use vault_protocol::{RequestId, windows::Client};

        let deadline = Instant::now() + Duration::from_secs(15);
        std::fs::metadata(vault_protocol::bootstrap::LAUNCH_FILE)
            .expect("read bootstrap metadata in the launch directory");
        let (mut client, session) = Client::connect_from_launch_workspace(deadline).unwrap();
        let mut opened = client
            .open_document_handle(
                reader::Request {
                    id: RequestId([1; 16]),
                    session,
                    limit: SYNTHETIC_ADAPTER_BYTES.len() as u32,
                    report_access: true,
                },
                deadline,
            )
            .unwrap()
            .unwrap();
        assert_eq!(opened.name.as_str(), "extensionless");
        assert_eq!(opened.access, Some(vault_protocol::broker::Mode::View));
        let mut actual = Vec::new();
        opened.file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, SYNTHETIC_ADAPTER_BYTES);
        assert_eq!(
            opened.file.write_all(b"denied").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
        );
    }

    #[test]
    #[ignore = "spawned by the isolated folder test"]
    fn isolated_folder_fixture_child() {
        use vault_protocol::{RequestId, windows::Client};

        let deadline = Instant::now() + Duration::from_secs(15);
        let (mut client, session) = Client::connect_from_launch_workspace(deadline).unwrap();
        client
            .call_folder(
                folder::Request {
                    id: RequestId([1; 16]),
                    session,
                    after: None,
                    include_navigation: false,
                    include_child_request: false,
                    include_children: false,
                    include_dates: false,
                },
                deadline,
                |result| {
                    let page = result.unwrap();
                    assert_eq!(page.files.len(), 1);
                    assert_eq!(page.files[0].name, "extensionless");
                    assert_eq!(page.files[0].length, SYNTHETIC_ADAPTER_BYTES.len() as u64);
                },
            )
            .unwrap();
    }

    #[test]
    #[ignore = "spawned by the isolated write-back test"]
    fn isolated_write_back_fixture_child() {
        use std::io::Read;
        use vault_protocol::windows::{Client, local_document::LocalDocument};

        let deadline = Instant::now() + Duration::from_secs(15);
        let (mut client, session) = Client::connect_from_launch_workspace(deadline).unwrap();
        let (mut document, mut source) = LocalDocument::open(&mut client, session, 128, deadline)
            .expect("open the source in an isolated edit session");
        assert!(document.can_save());
        let mut actual = Vec::new();
        source.file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, SYNTHETIC_ADAPTER_BYTES);
        let saved = document
            .save(
                source.version,
                SAVED_ADAPTER_BYTES.len() as u32,
                SAVED_ADAPTER_BYTES,
                || deadline,
                || Ok(()),
            )
            .expect("commit the edit through the broker");
        assert_ne!(saved, source.version);
    }

    fn run_isolated_fixture(
        ready: crate::isolation::windows::ReadyProcess,
        mut poll: impl FnMut(&mut Endpoint) -> Result<bool, Error>,
    ) {
        let (process, mut endpoint, _) = ready.resume().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !process.has_exited().unwrap() {
            if let Err(error) = poll(&mut endpoint) {
                assert!(
                    process.wait_for_exit(Duration::from_secs(1)).unwrap(),
                    "{error:?}"
                );
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(process.fixture_exit_code(), 0);
    }

    #[test]
    #[ignore = "requires native Windows EFS for the test identity on a fixed local volume"]
    fn read_handle_adapter_receives_one_read_only_file_over_the_pinned_pipe() {
        use crate::{
            coordinator::{ApprovalIntent, AuthenticationEvidence, DocumentTarget},
            ipc::windows::{LaunchIdentity, service_user_sid},
            isolation::windows::{LaunchPolicy, SuspendedProcess},
            sessions::PresenceProfile,
            windows_security::create_service_directory,
        };
        use std::{
            fs,
            io::{Read, Write},
            os::windows::process::CommandExt,
            process::{Child, Command},
        };
        use vault_core::{
            policy::Grant,
            storage::{
                envelope::{CollectionIdentity, CollectionKey},
                manifest::{Entry, ManifestId, Name, Target},
                sqlite::Store,
            },
        };
        use vault_protocol::{
            Operation, RequestId, ResourceId, VaultId, VersionId, windows::Client,
        };
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0,
            System::Threading::{
                CREATE_SUSPENDED, GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
            },
        };

        struct SuspendedChild(Child);

        impl Drop for SuspendedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        const BYTES: &[u8] = SYNTHETIC_ADAPTER_BYTES;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-reader-pipe-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&root).unwrap();
        let workspace = root.join("workspace");
        let pin = create_service_directory(&workspace, &service_user_sid().unwrap()).unwrap();
        let browse = std::env::var_os("MEXASAFE_TEST_FOLDER").is_some();
        let edit = std::env::var_os("MEXASAFE_TEST_WRITE_BACK").is_some();
        assert!(!browse || !edit);
        let isolated = std::env::var_os("MEXASAFE_TEST_INTERACTIVE_PID").map(|_| {
            let launch = LaunchIdentity::active_console_fixture().unwrap();
            let test = if browse {
                "ipc::windows::endpoint::tests::isolated_folder_fixture_child"
            } else if edit {
                "ipc::windows::endpoint::tests::isolated_write_back_fixture_child"
            } else {
                "ipc::windows::endpoint::tests::isolated_read_handle_fixture_child"
            };
            let policy = LaunchPolicy {
                less_privileged_container: std::env::var_os("MEXASAFE_TEST_LPAC").is_some(),
                arguments: vec!["--ignored".into(), "--exact".into(), test.into()],
                ..LaunchPolicy::default()
            };
            let caller = launch.execution();
            let child = SuspendedProcess::start_with_policy(
                launch,
                &std::env::current_exe().unwrap(),
                &workspace,
                policy,
            )
            .unwrap();
            (caller, child)
        });
        let caller = isolated.as_ref().map_or(
            ExecutionIdentity {
                principal: PrincipalId([1; 16]),
                logon: 2,
                windows_session: 3,
                process_instance: [4; 16],
                profile: ProfileId([5; 16]),
            },
            |(caller, _)| *caller,
        );
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let version = VersionId([8; 16]);
        let scope = CollectionIdentity {
            vault,
            collection: [9; 16],
            key_id: [10; 16],
        };
        let key = CollectionKey::generate(scope).unwrap();
        let mut store = Store::create(&root.join("synthetic.db"), scope).unwrap();
        let manifest = ManifestId {
            directory: [11; 16],
            revision: [12; 16],
        };
        let file: Target = store
            .stage_object(&key, resource, version, BYTES.len() as u64, BYTES)
            .unwrap();
        store
            .stage_directory(
                &key,
                manifest,
                &[Entry {
                    name: Name::new("extensionless").unwrap(),
                    target: file,
                }],
            )
            .unwrap();
        let prepared = store.prepare(&key, None, manifest).unwrap();
        store.publish(prepared).unwrap();
        let operations = if browse {
            vec![Operation::BrowseMetadata]
        } else if edit {
            vec![Operation::View, Operation::Edit]
        } else {
            vec![Operation::View]
        };
        let authority = Coordinator::new(
            [13; 8],
            1,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: operations.clone(),
            }],
        );
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: vec![resource],
            operations,
            credential: [14; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let approval = if browse {
            authority.begin_folder_metadata_authentication(u64::MAX, intent)
        } else {
            authority.begin_authentication(u64::MAX, intent)
        }
        .unwrap();
        let session = approval.session;
        authority
            .activate(
                session,
                AuthenticationEvidence {
                    challenge: approval.challenge,
                    credential: [14; 16],
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        if browse {
            let (_, child) = isolated.expect("folder test requires a Windows fixture user");
            let ready = child.prepare_connection(session).unwrap();
            let mut worker =
                SessionFolder::new(session, vault, vec![resource], Vec::new(), store, key);
            run_isolated_fixture(ready, |endpoint| {
                endpoint.poll_folder(
                    &authority,
                    Duration::from_secs(5),
                    &mut worker,
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                )
            });
            drop(worker);
            drop(pin);
            fs::remove_dir_all(root).unwrap();
            return;
        }
        let mut worker = SessionDocument::new(
            DocumentTarget {
                session,
                vault,
                resource,
            },
            Vec::new(),
            store,
            key,
        );
        if let Some((_, child)) = isolated {
            let mode = if edit {
                vault_protocol::broker::Mode::Edit
            } else {
                vault_protocol::broker::Mode::View
            };
            let ready = child
                .prepare_read_handle_connection(session, workspace.clone(), mode)
                .unwrap();
            run_isolated_fixture(ready, |endpoint| {
                endpoint.poll_one(
                    &authority,
                    Duration::from_secs(5),
                    &mut worker,
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                )
            });
            if edit {
                let request = document::Request {
                    id: RequestId([2; 16]),
                    session,
                    command: document::Command::Open { limit: 128 },
                };
                let mut frame = [0; 128];
                let used = document::encode_request(&request, &mut frame).unwrap();
                worker
                    .dispatch(&authority, caller, &frame[..used], |reply| {
                        assert!(matches!(
                            document::decode_response(&request, reply).unwrap().outcome,
                            Ok(document::Success::Opened { version: current, bytes, .. })
                                if current != version && bytes == SAVED_ADAPTER_BYTES
                        ));
                        Ok::<_, ()>(())
                    })
                    .unwrap();
            }
            drop(worker);
            drop(pin);
            fs::remove_dir_all(root).unwrap();
            return;
        }
        assert!(!edit, "write-back test requires a Windows fixture user");
        let handle = |rights| {
            // SAFETY: the fixture owns the returned loopback process handle.
            let raw =
                unsafe { OpenProcess(rights | PROCESS_SYNCHRONIZE, 0, GetCurrentProcessId()) };
            assert!(!raw.is_null());
            unsafe { OwnedHandle::from_raw_handle(raw) }
        };
        let target = AdapterReaderTarget::fixture(handle(PROCESS_DUP_HANDLE), session, caller);
        let mut binding = ReadHandleBinding {
            target,
            directory: workspace.clone(),
            delivered: false,
            mode: vault_protocol::broker::Mode::View,
            edit_base: None,
        };
        let (pipe_name, mut server) = test_pipe();
        let deadline = Instant::now() + Duration::from_secs(30);
        let request = |id, session, limit| reader::Request {
            id: RequestId([id; 16]),
            session,
            limit,
            report_access: true,
        };
        let limit = BYTES.len() as u32;
        let (authority, worker) = std::thread::scope(|scope| {
            let background = scope.spawn(move || {
                server.connect(deadline).unwrap();
                for enabled in [false, true, true, true, true] {
                    let mut frame = [0; wire::MAX_REQUEST_BYTES];
                    let used = server.read(&mut frame, deadline).unwrap();
                    let request = reader::decode_request(&frame[..used]).unwrap();
                    deliver_read_handle(
                        &authority,
                        &worker,
                        enabled.then_some(&mut binding),
                        request,
                        caller,
                        deadline,
                        |reply| server.write(reply, deadline),
                    )
                    .unwrap();
                }
                assert!(binding.delivered);
                (authority, worker, server)
            });
            let mut client = Client::connect(
                &pipe_name,
                handle(PROCESS_QUERY_LIMITED_INFORMATION),
                deadline,
            )
            .unwrap();
            for (id, session, bytes, refused) in [
                (1, session, limit, reader::Failure::Denied),
                (2, SessionId([99; 16]), limit, reader::Failure::Denied),
                (3, session, limit - 1, reader::Failure::TooLarge),
            ] {
                assert!(matches!(
                    client.open_document_handle(request(id, session, bytes), deadline),
                    Ok(Err(failure)) if failure == refused
                ));
                assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
            }
            let mut opened = client
                .open_document_handle(request(4, session, limit), deadline)
                .unwrap()
                .unwrap();
            assert_eq!(opened.name.as_str(), "extensionless");
            assert_eq!(opened.access, Some(vault_protocol::broker::Mode::View));
            assert_eq!((opened.version, opened.length), (version, limit));
            assert_eq!(
                opened.file.write_all(b"denied").unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let mut actual = Vec::new();
            opened.file.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, BYTES);
            assert!(matches!(
                client.open_document_handle(request(5, session, limit), deadline),
                Ok(Err(reader::Failure::Denied))
            ));
            let (authority, worker, _server) = background.join().unwrap();
            drop(opened);
            assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
            (authority, worker)
        });

        // Use a separate process so the failed delivery can take the actual
        // termination path. The test binary never executes in the child.
        let child = SuspendedChild(
            Command::new(std::env::current_exe().unwrap())
                .creation_flags(CREATE_SUSPENDED)
                .spawn()
                .unwrap(),
        );
        let process = child.0.as_handle().try_clone_to_owned().unwrap();
        let mut binding = ReadHandleBinding {
            target: AdapterReaderTarget::fixture(process, session, caller),
            directory: workspace.clone(),
            delivered: false,
            mode: vault_protocol::broker::Mode::View,
            edit_base: None,
        };
        let request = request(6, session, limit);
        let mut sent_ready = false;
        let result = deliver_read_handle(
            &authority,
            &worker,
            Some(&mut binding),
            request,
            caller,
            Instant::now() + Duration::from_secs(30),
            |reply| {
                sent_ready = matches!(reader::decode_reply(request, reply), Ok(Ok(_)));
                Err(Error::Backpressure)
            },
        );
        assert!(sent_ready);
        assert!(matches!(result, Err(Error::Closed)));
        assert!(!binding.delivered);
        assert!(
            authority
                .pending_cleanup()
                .unwrap()
                .contains(&(session, RevokeReason::IsolationFailed))
        );
        // SAFETY: the child owns this process handle throughout the wait.
        assert_eq!(
            unsafe { WaitForSingleObject(child.0.as_raw_handle(), 5_000) },
            WAIT_OBJECT_0
        );
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
        drop(worker);
        drop(pin);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_client_receives_folder_rows_and_closes_on_a_wrong_reply() {
        use vault_protocol::{
            RequestId, ResourceId, SessionId, VersionId,
            windows::{Client, Error as ClientError},
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        };

        let (name, mut server) = test_pipe();
        // SAFETY: OpenProcess returns an owned limited handle to the loopback server.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!raw.is_null());
        // SAFETY: The result is a valid independently owned handle.
        let service = unsafe { OwnedHandle::from_raw_handle(raw) };
        let deadline = Instant::now() + Duration::from_secs(5);
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                server.connect(deadline).unwrap();
                for wrong in [false, true] {
                    let mut buffer = [0; wire::MAX_REQUEST_BYTES];
                    let used = server.read(&mut buffer, deadline).unwrap();
                    let mut request = folder::decode_request(&buffer[..used]).unwrap();
                    if wrong {
                        request.id = RequestId([99; 16]);
                    }
                    let page = folder::Page {
                        snapshot: [10; 16],
                        parents: vec!["Reports"],
                        more: false,
                        can_request_parent: false,
                        can_request_child: false,
                        children: Vec::new(),
                        files: [("index", 1), ("notes", 2)]
                            .into_iter()
                            .map(|(name, id)| folder::File {
                                resource: ResourceId([id; 16]),
                                version: VersionId([7; 16]),
                                name,
                                length: 10,
                                created_at: (id == 1)
                                    .then(|| std::num::NonZeroU64::new(1_738_012_620).unwrap()),
                            })
                            .collect(),
                    };
                    let mut payload = vec![0; folder::MAX_REPLY_BYTES];
                    let used = folder::encode_reply(request, Ok(&page), &mut payload).unwrap();
                    server.write(&payload[..used], deadline).unwrap();
                }
                server
            });
            let mut client = Client::connect(&name, service, deadline).unwrap();
            let request = folder::Request {
                id: RequestId([3; 16]),
                session: SessionId([4; 16]),
                after: None,
                include_navigation: false,
                include_child_request: false,
                include_children: false,
                include_dates: true,
            };
            client
                .call_folder(request, deadline, |result| {
                    let page = result.unwrap();
                    assert_eq!(page.parents, ["Reports"]);
                    assert_eq!(page.files[0].name, "index");
                    assert_eq!(page.files[1].name, "notes");
                    assert_eq!(
                        page.files[0].created_at.map(std::num::NonZeroU64::get),
                        Some(1_738_012_620)
                    );
                    assert_eq!(page.files[1].created_at, None);
                })
                .unwrap();
            assert!(matches!(
                client.call_folder(request, deadline, |_| ()),
                Err(ClientError::Document(document::Error::WrongResponse))
            ));
            assert!(matches!(
                client.call_folder(request, deadline, |_| ()),
                Err(ClientError::Closed)
            ));
            let _server = worker.join().unwrap();
        });
    }

    #[test]
    fn connector_client_correlates_a_row_and_closes_after_a_wrong_reply() {
        use vault_protocol::{
            RequestId, SessionId,
            windows::{Client, Error as ClientError},
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        };
        let (name, mut server) = test_pipe();
        // SAFETY: obtain an owned limited handle to the loopback server.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!raw.is_null());
        // SAFETY: OpenProcess transferred a valid handle to this test.
        let service = unsafe { OwnedHandle::from_raw_handle(raw) };
        let deadline = Instant::now() + Duration::from_secs(5);
        let session = SessionId([3; 16]);
        let record = database::RecordId([4; 16]);
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                server.connect(deadline).unwrap();
                for id in [RequestId([1; 16]), RequestId([99; 16])] {
                    let mut request = [0; database::MAX_REQUEST_BYTES];
                    let used = loop {
                        if let Some(used) = server.try_read(&mut request).unwrap() {
                            break used;
                        }
                        wait(deadline).unwrap();
                    };
                    let decoded = database::decode_request(&request[..used]).unwrap();
                    assert_eq!(decoded.session, session);
                    assert!(
                        matches!(decoded.command, database::Command::Read(found) if found == record)
                    );
                    let mut response = [0; database::MAX_REPLY_BYTES];
                    let used = database::encode_reply(
                        id,
                        database::Reply::Found {
                            revision: 1,
                            value: b"synthetic row",
                        },
                        &mut response,
                    )
                    .unwrap();
                    server.write(&response[..used], deadline).unwrap();
                }
                server
            });
            let mut client = Client::connect(&name, service, deadline).unwrap();
            let request = |id| database::Request {
                id: RequestId([id; 16]),
                session,
                command: database::Command::Read(record),
            };
            client
                .call_database(request(1), deadline, |reply| {
                    assert!(
                        reply
                            == database::Reply::Found {
                                revision: 1,
                                value: b"synthetic row"
                            }
                    );
                })
                .unwrap();
            assert!(matches!(
                client.call_database(request(2), deadline, |_| ()),
                Err(ClientError::Frame(_))
            ));
            assert!(matches!(
                client.call_database(request(3), deadline, |_| ()),
                Err(ClientError::Closed)
            ));
            let _server = worker.join().unwrap();
        });
    }
}
