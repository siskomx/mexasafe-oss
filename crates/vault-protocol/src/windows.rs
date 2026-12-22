//! Local IPC client transport. The trusted launcher supplies both the address
//! and a nonescalating, pinned handle to the service process out of band.

use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
        ERROR_NO_DATA, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE, LocalFree, WAIT_FAILED, WAIT_TIMEOUT,
    },
    Networking::WindowsWebServices::{WEBAUTHN_API_VERSION_6, WebAuthNGetApiVersionNumber},
    Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        Pipes::{
            GetNamedPipeInfo, GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_READMODE_MESSAGE,
            PIPE_SERVER_END, PIPE_TYPE_MESSAGE, SetNamedPipeHandleState,
        },
        Threading::{GetCurrentProcess, GetProcessId, WaitForSingleObject},
    },
};

pub mod companion;
mod discovery;
mod installation;
pub mod local_document;

pub use crate::bootstrap::PIPE_PREFIX;
pub use crate::installation::update::{ReviewedUpdate, UpdateReview};
pub use discovery::InstalledService;
use zeroize::Zeroizing;

use crate::{
    Command, Request, RequestId, ResourceId, Response, SessionId, Success,
    bootstrap::{LAUNCH_FILE, LaunchRecord, RECORD_BYTES, address_suffix},
    broker, database, document, folder, prompt, wire,
};

/// Specific read/write data, read/write attributes, read control and
/// synchronize rights. Avoid GENERIC_WRITE, which includes create-instance.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_0183;
const RETRY: Duration = Duration::from_millis(2);

/// Minimum native API used to verify the reported USB transport.
pub const MIN_SECURITY_KEY_API_VERSION: u32 = WEBAUTHN_API_VERSION_6;

/// Return the administrator-verified offer or pending update transition.
pub fn reviewed_update() -> Result<UpdateReview, Error> {
    installation::update_review()
}

/// Resolve the desktop beside the service image from protected installation metadata.
pub fn installed_desktop_path() -> Result<PathBuf, Error> {
    let (bytes, _) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    Ok(Path::new(record.executable).with_file_name("vault-desktop.exe"))
}

pub fn security_key_api_version() -> u32 {
    // SAFETY: Windows takes no arguments and reports the native API version.
    unsafe { WebAuthNGetApiVersionNumber() }
}

#[derive(Debug)]
pub enum Error {
    InvalidAddress,
    InvalidBootstrap,
    InvalidInstallation,
    UnverifiedReleaseImage,
    Io(io::Error),
    Deadline,
    UnexpectedServer,
    ServiceExited,
    WrongEndpoint,
    Closed,
    PartialMessage,
    Frame(wire::DecodeError),
    Document(document::Error),
    Prompt(prompt::Error),
    WrongResponse,
}

pub struct Client {
    pipe: Option<OwnedHandle>,
    service: OwnedHandle,
    pid: u32,
}

pub struct DocumentReadHandle {
    session: SessionId,
    pub file: File,
    pub version: crate::VersionId,
    pub length: u32,
    pub name: Zeroizing<String>,
    pub access: Option<broker::Mode>,
}

impl document::transfer::Channel for Client {
    type Error = Error;

    fn call<T>(
        &mut self,
        request: &document::Request<'_>,
        deadline: Instant,
        consume: impl FnOnce(document::Response<'_>) -> T,
    ) -> Result<T, Error> {
        self.call_document(request, deadline, consume)
    }
}

impl Client {
    /// Claim the read handle sent to this exact process by the verified service.
    pub fn open_document_handle(
        &mut self,
        request: document::reader::Request,
        deadline: Instant,
    ) -> Result<Result<DocumentReadHandle, document::reader::Failure>, Error> {
        use document::reader::{REPLY_BYTES, REQUEST_BYTES, decode_reply};

        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let mut upload = [0; REQUEST_BYTES];
            let length = request.encode(&mut upload).map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload[..length], deadline)?;
            let mut frame = Zeroizing::new([0; REPLY_BYTES]);
            let length = read_message(pipe, &mut frame[..], deadline)?;
            self.verify_server(pipe)?;
            let ready = match decode_reply(request, &frame[..length]).map_err(Error::Document)? {
                Ok(ready) => ready,
                Err(failure) => return Ok(Err(failure)),
            };
            let handle = usize::try_from(ready.handle).map_err(|_| Error::WrongResponse)?;
            // SAFETY: the authenticated service placed this one-use handle
            // in the exact bound process, and the reply passed its checks.
            let file = unsafe { File::from_raw_handle(handle as *mut c_void) };
            Ok(Ok(DocumentReadHandle {
                session: request.session,
                file,
                version: ready.version,
                length: ready.length,
                name: Zeroizing::new(ready.name.to_owned()),
                access: ready.access,
            }))
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    fn start_prompt(deadline: Instant) -> Result<(Self, SessionId), Error> {
        let (client, session) = Self::connect_from_launch_workspace(deadline)?;
        let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
        discovery::authenticate_prompt(&client.service, pipe)?;
        client.send_prompt(&prompt::encode_hello(session), deadline)?;
        Ok((client, session))
    }

    fn send_prompt(&self, bytes: &[u8], deadline: Instant) -> Result<(), Error> {
        let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
        self.verify_server(pipe)?;
        write_message(pipe, bytes, deadline)
    }

    fn read_prompt(&self, bytes: &mut [u8], deadline: Instant) -> Result<usize, Error> {
        let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
        let used = read_message(pipe, bytes, deadline)?;
        self.verify_server(pipe)?;
        Ok(used)
    }

    fn prompt_receipt(&self, binding: prompt::Binding, deadline: Instant) -> Result<(), Error> {
        let mut receipt = [0; prompt::RECEIPT_BYTES];
        let used = self.read_prompt(&mut receipt, deadline)?;
        prompt::check_receipt(binding, &receipt[..used]).map_err(Error::Prompt)
    }

    /// Call from the installed restricted executable before changing its
    /// service-provisioned working directory. The launch file carries only a
    /// rendezvous address and a limited handle the service put in this process.
    pub fn connect_from_launch_workspace(deadline: Instant) -> Result<(Self, SessionId), Error> {
        let file = File::open(LAUNCH_FILE).map_err(Error::Io)?;
        let mut bytes = Vec::with_capacity(RECORD_BYTES + 1);
        file.take((RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(Error::Io)?;
        let record = LaunchRecord::decode(&bytes).map_err(|_| Error::InvalidBootstrap)?;
        let raw = usize::try_from(record.service_handle()).map_err(|_| Error::InvalidBootstrap)?;
        let mut copied = null_mut();
        // SAFETY: raw is a numeric handle in this process table, never a
        // dereferenced pointer. Invalid handles fail the native call. Do not
        // close the source handle based on a parsed integer.
        let ok = unsafe {
            let current = GetCurrentProcess();
            DuplicateHandle(
                current,
                raw as _,
                current,
                &mut copied,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        // SAFETY: the successful call returned an independently owned handle.
        let service = unsafe { OwnedHandle::from_raw_handle(copied) };
        let client = Self::connect(&record.pipe_name(), service, deadline)?;
        Ok((client, record.session()))
    }

    /// The launcher grants only limited query and synchronize access on the
    /// original service process handle. Never obtain it using the PID supplied
    /// by the pipe. The service must retain its endpoint for the worker's life.
    pub fn connect(
        name: &str,
        trusted_service: OwnedHandle,
        deadline: Instant,
    ) -> Result<Self, Error> {
        if !valid_address(name) {
            return Err(Error::InvalidAddress);
        }
        Self::connect_authenticated(name, trusted_service, SECURITY_IDENTIFICATION, deadline)
    }

    fn connect_authenticated(
        name: &str,
        trusted_service: OwnedHandle,
        level: FILE_FLAGS_AND_ATTRIBUTES,
        deadline: Instant,
    ) -> Result<Self, Error> {
        require_live(&trusted_service)?;
        let pid = service_pid(&trusted_service)?;

        let pipe = connect_pipe(name, level, deadline)?;
        let client = Self {
            pipe: Some(pipe),
            service: trusted_service,
            pid,
        };
        let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
        client.verify_server(pipe)?;
        require_message_client(pipe)?;
        // Windows retains no arguments after this synchronous mode change.
        let mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
        // SAFETY: the pipe handle and mode value remain live for the call.
        if unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, null(), null()) } == 0 {
            return Err(last_error());
        }
        Ok(client)
    }

    /// Serialize the request and correlate its response. A failed exchange
    /// closes the pipe so an old or partial response cannot satisfy a retry.
    pub fn call(&mut self, request: &Request, deadline: Instant) -> Result<Response, Error> {
        let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
        let result = self.exchange(pipe, request, deadline);
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Exchange a document message. The receive callback borrows a
    /// zeroized buffer only until it returns.
    pub fn call_document<T>(
        &mut self,
        request: &document::Request<'_>,
        deadline: Instant,
        receive: impl FnOnce(document::Response<'_>) -> T,
    ) -> Result<T, Error> {
        let result = self.exchange_document(request, deadline, receive);
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    fn exchange_document<T>(
        &self,
        request: &document::Request<'_>,
        deadline: Instant,
        receive: impl FnOnce(document::Response<'_>) -> T,
    ) -> Result<T, Error> {
        let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
        let mut upload = Zeroizing::new(vec![0; document::MAX_REQUEST_BYTES]);
        let used = document::encode_request(request, &mut upload).map_err(Error::Document)?;
        self.verify_server(pipe)?;
        write_message(pipe, &upload[..used], deadline)?;
        drop(upload);

        let mut reply = Zeroizing::new(vec![0; document::MAX_RESPONSE_BYTES]);
        let used = read_message(pipe, &mut reply, deadline)?;
        self.verify_server(pipe)?;
        let response =
            document::decode_response(request, &reply[..used]).map_err(Error::Document)?;
        Ok(receive(response))
    }

    pub fn request_retention_change(
        &mut self,
        request: document::retention::Request,
        deadline: Instant,
    ) -> Result<Result<document::retention::State, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload, deadline)?;
            let mut response = [0; document::retention::REPLY_BYTES];
            let used = read_message(pipe, &mut response, deadline)?;
            self.verify_server(pipe)?;
            document::retention::decode_reply(request, &response[..used]).map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Submit or check a restore on the service-pinned file details pipe.
    pub fn request_history_restore(
        &mut self,
        request: document::history_restore::Request,
        deadline: Instant,
    ) -> Result<Result<broker::restore::State, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let mut upload = [0; document::history_restore::REQUEST_BYTES];
            let used = request.encode(&mut upload).map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload[..used], deadline)?;
            let mut reply = [0; broker::RESPONSE_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            document::history_restore::decode_reply(request, &reply[..used])
                .map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None
        }
        result
    }

    /// Request a separately approved preview from the pinned file details pipe.
    pub fn request_history_preview(
        &mut self,
        request: document::history_preview::Request,
        deadline: Instant,
    ) -> Result<broker::Reply, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let mut upload = [0; document::history_preview::REQUEST_BYTES];
            let used = request.encode(&mut upload).map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload[..used], deadline)?;
            let mut reply = [0; broker::RESPONSE_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            document::history_preview::decode_reply(request, &reply[..used])
                .map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// List app profiles for the retained row on the pinned History pipe.
    pub fn history_preview_profiles(
        &mut self,
        request: document::history_preview::ListProfiles,
        deadline: Instant,
    ) -> Result<Result<broker::profiles::Page, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload, deadline)?;
            let mut reply = Zeroizing::new([0; broker::profiles::REPLY_BYTES]);
            let used = read_message(pipe, &mut reply[..], deadline)?;
            self.verify_server(pipe)?;
            document::history_preview::decode_profile_reply(request, &reply[..used])
                .map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Read the installed app policy through an authorized file metadata pipe.
    pub fn review_application_policy(
        &mut self,
        request: document::app_policy::Request,
        deadline: Instant,
    ) -> Result<Result<document::app_policy::Page, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload, deadline)?;
            let mut reply = Zeroizing::new([0; document::app_policy::REPLY_BYTES]);
            let used = read_message(pipe, &mut reply[..], deadline)?;
            self.verify_server(pipe)?;
            document::app_policy::decode_reply(request, &reply[..used]).map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Request or check an export through the pinned file details pipe.
    pub fn request_file_export(
        &mut self,
        request: document::export_request::Request<'_>,
        deadline: Instant,
    ) -> Result<Result<broker::export::Receipt, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let mut upload = Zeroizing::new([0; document::export_request::REQUEST_BYTES]);
            let used = request.encode(&mut upload[..]).map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload[..used], deadline)?;
            let mut reply = [0; document::export_request::REPLY_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            document::export_request::decode_reply(request, &reply[..used]).map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Observe or close the preview admitted through this pinned History pipe.
    pub fn history_preview_control(
        &mut self,
        request: document::history_preview::Control,
        deadline: Instant,
    ) -> Result<Result<broker::OpenState, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload, deadline)?;
            let mut reply = [0; broker::RESPONSE_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            document::history_preview::decode_state(request, &reply[..used])
                .map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Read one metadata page from the service-pinned restricted folder pipe.
    pub fn call_folder<T>(
        &mut self,
        request: folder::Request,
        deadline: Instant,
        receive: impl FnOnce(Result<folder::Page<'_>, folder::Failure>) -> T,
    ) -> Result<T, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload, deadline)?;
            let mut reply = Zeroizing::new(vec![0; folder::MAX_REPLY_BYTES]);
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            let response =
                folder::decode_reply(request, &reply[..used]).map_err(Error::Document)?;
            Ok(receive(response))
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    pub fn select_folder_file(
        &mut self,
        request: folder::selection::Request,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(request.id, request.encode(), deadline)
    }

    pub fn select_approved_folder_file(
        &mut self,
        request: folder::selection::Request,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(request.id, request.encode_for_approved_folder(), deadline)
    }

    pub fn open_parent_folder(
        &mut self,
        id: RequestId,
        row: folder::Row,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(id, folder::selection::encode_parent(id, row), deadline)
    }

    pub fn request_folder_handoff(
        &mut self,
        id: RequestId,
        row: folder::Row,
        kind: folder::selection::Handoff,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(
            id,
            folder::selection::encode_handoff(id, row, kind),
            deadline,
        )
    }

    pub fn open_child_folder(
        &mut self,
        id: RequestId,
        row: folder::Row,
        name: &str,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(
            id,
            folder::selection::encode_child(id, row, name).map(Zeroizing::new),
            deadline,
        )
    }

    pub fn navigate_folder(
        &mut self,
        id: RequestId,
        session: SessionId,
        snapshot: [u8; 16],
        child: Option<&str>,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(
            id,
            folder::selection::encode_navigation(id, session, snapshot, child).map(Zeroizing::new),
            deadline,
        )
    }

    fn folder_selection(
        &mut self,
        id: RequestId,
        request: Result<impl AsRef<[u8]>, document::Error>,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let upload = request.map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, upload.as_ref(), deadline)?;
            let mut reply = [0; folder::selection::REPLY_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            folder::selection::decode_command_reply(id, &reply[..used]).map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    pub fn confirm_folder_presented(
        &mut self,
        request: folder::selection::Presentation,
        deadline: Instant,
    ) -> Result<Result<(), folder::Failure>, Error> {
        self.folder_selection(request.id, request.encode(), deadline)
    }

    pub fn folder_navigation_status(
        &mut self,
        request: folder::selection::StatusRequest,
        deadline: Instant,
    ) -> Result<Result<folder::selection::Status, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let frame = request.encode().map_err(Error::Document)?;
            self.verify_server(pipe)?;
            write_message(pipe, &frame, deadline)?;
            let mut reply = [0; folder::selection::STATUS_WITH_SAVE_BYTES];
            let used = read_message(pipe, &mut reply, deadline)?;
            self.verify_server(pipe)?;
            request
                .decode_reply(&reply[..used])
                .map_err(|error| Error::Document(document::Error::Wire(error)))
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    pub fn folder_applications(
        &mut self,
        request: folder::applications::Request,
        deadline: Instant,
    ) -> Result<Result<broker::profiles::Page, broker::Refusal>, Error> {
        self.discover_folder_applications(request, false, deadline)
    }

    pub fn approved_folder_applications(
        &mut self,
        request: folder::applications::Request,
        deadline: Instant,
    ) -> Result<Result<broker::profiles::Page, broker::Refusal>, Error> {
        self.discover_folder_applications(request, true, deadline)
    }

    fn discover_folder_applications(
        &mut self,
        request: folder::applications::Request,
        approved_only: bool,
        deadline: Instant,
    ) -> Result<Result<broker::profiles::Page, broker::Refusal>, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            self.verify_server(pipe)?;
            if approved_only {
                let upload = request
                    .encode_for_approved_folder()
                    .map_err(Error::Document)?;
                write_message(pipe, &upload, deadline)?;
            } else {
                let upload = request.encode().map_err(Error::Document)?;
                write_message(pipe, &upload, deadline)?;
            }
            let mut reply = Zeroizing::new([0; folder::applications::REPLY_BYTES]);
            let used = read_message(pipe, &mut reply[..], deadline)?;
            self.verify_server(pipe)?;
            folder::applications::decode_reply(request, &reply[..used]).map_err(Error::Document)
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    /// Send an operation from within the pinned connector process.
    /// A transport error ends the session. Reconcile writes before retry.
    pub fn call_database<T>(
        &mut self,
        request: database::Request<'_>,
        deadline: Instant,
        receive: impl FnOnce(database::Reply<'_>) -> T,
    ) -> Result<T, Error> {
        let result = (|| {
            let pipe = self.pipe.as_ref().ok_or(Error::Closed)?;
            let mut upload = Zeroizing::new([0; database::MAX_REQUEST_BYTES]);
            let used = database::encode_request(request, &mut upload).map_err(Error::Frame)?;
            self.verify_server(pipe)?;
            write_message(pipe, &upload[..used], deadline)?;
            drop(upload);

            let mut reply = Zeroizing::new([0; database::MAX_REPLY_BYTES]);
            let used = read_message(pipe, &mut reply[..], deadline)?;
            self.verify_server(pipe)?;
            let response =
                database::decode_reply(request.id, &reply[..used]).map_err(Error::Frame)?;
            Ok(receive(response))
        })();
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    fn exchange(
        &self,
        pipe: &OwnedHandle,
        request: &Request,
        deadline: Instant,
    ) -> Result<Response, Error> {
        let frame = wire::encode_request(request).map_err(Error::Frame)?;
        self.verify_server(pipe)?;
        write_message(pipe, &frame, deadline)?;
        let response = read_response(pipe, deadline)?;
        self.verify_server(pipe)?;
        verify_response(request, response)
    }

    fn verify_server(&self, pipe: &OwnedHandle) -> Result<(), Error> {
        require_live(&self.service)?;
        let mut pid = 0;
        // SAFETY: the client pipe is owned and pid is writable.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
            return Err(last_error());
        }
        if pid != self.pid {
            return Err(Error::UnexpectedServer);
        }
        require_live(&self.service)
    }
}

/// The first authenticated frame selects the prompt ceremony.
pub enum PromptExchange<'a> {
    Approval(PromptClient, prompt::Offer<'a>),
    Database(PromptClient, prompt::database::Offer<'a>),
    Enrollment(EnrollmentClient, prompt::enrollment::Creation<'a>),
    Export(PromptClient, prompt::export::Offer<'a>),
    DocumentChange(PromptClient, prompt::document_change::Offer<'a>),
    Folder(PromptClient, prompt::folder::Offer<'a>),
    Handoff(PromptClient, prompt::handoff::Offer<'a>),
    HistoryPreview(PromptClient, prompt::HistoryPreviewOffer<'a>),
    VersionedOpen(PromptClient, prompt::VersionedOpenOffer<'a>),
    Checkpoint(PromptClient, prompt::Offer<'a>),
    SharedView(PromptClient, prompt::SharedViewOffer<'a>),
    Metadata(PromptClient, prompt::Offer<'a>),
    Renewal(PromptClient, prompt::Offer<'a>),
    Import(PromptClient, prompt::import::Offer<'a>),
    FileCopy(PromptClient, prompt::import::Offer<'a>),
    CreateFile(PromptClient, prompt::import::Offer<'a>),
    CreateFolder(PromptClient, prompt::import::Offer<'a>),
    SqliteSetup(PromptClient, prompt::import::Offer<'a>),
    PostgresSetup(PromptClient, prompt::import::Offer<'a>),
    SqlServerSetup(PromptClient, prompt::import::Offer<'a>),
    Migration(PromptClient, prompt::migration::Offer<'a>),
    FolderCopy(PromptClient, prompt::migration::Offer<'a>),
    Share(PromptClient, prompt::share::Offer<'a>),
    SharedBrowse(PromptClient, prompt::shared_browse::Offer<'a>),
}

pub fn receive_prompt<T>(
    deadline: Instant,
    run: impl FnOnce(PromptExchange<'_>) -> T,
) -> Result<T, Error> {
    let (client, session) = Client::start_prompt(deadline)?;
    let mut bytes = Zeroizing::new(vec![
        0;
        prompt::MAX_OFFER_BYTES
            .max(prompt::enrollment::MAX_CREATION_BYTES)
            .max(prompt::import::MAX_OFFER_BYTES)
            .max(prompt::database::MAX_OFFER_BYTES)
            .max(prompt::export::MAX_OFFER_BYTES)
            .max(prompt::document_change::MAX_OFFER_BYTES)
            .max(prompt::folder::MAX_OFFER_BYTES)
            .max(prompt::handoff::MAX_OFFER_BYTES)
            .max(prompt::MAX_HISTORY_PREVIEW_OFFER_BYTES)
            .max(prompt::MAX_SHARED_VIEW_OFFER_BYTES)
            .max(prompt::migration::MAX_OFFER_BYTES)
            .max(prompt::share::MAX_OFFER_BYTES)
            .max(prompt::shared_browse::MAX_OFFER_BYTES)
    ]);
    let used = client.read_prompt(&mut bytes, deadline)?;
    let exchange = match prompt::decode_initial_offer(&bytes[..used]).map_err(Error::Prompt)? {
        prompt::InitialOffer::Approval(offer) if offer.binding.session == session => {
            PromptExchange::Approval(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Database(offer) if offer.binding.session == session => {
            PromptExchange::Database(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Export(offer) if offer.binding.session == session => {
            PromptExchange::Export(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::DocumentChange(offer) if offer.binding.session == session => {
            PromptExchange::DocumentChange(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Folder(offer) if offer.binding.session == session => {
            PromptExchange::Folder(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Handoff(offer) if offer.binding.session == session => {
            PromptExchange::Handoff(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::HistoryPreview(offer)
            if offer.document.binding.session == session =>
        {
            PromptExchange::HistoryPreview(
                PromptClient {
                    client,
                    binding: offer.document.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Metadata(offer) if offer.binding.session == session => {
            PromptExchange::Metadata(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::VersionedOpen(offer) if offer.document.binding.session == session => {
            PromptExchange::VersionedOpen(
                PromptClient {
                    client,
                    binding: offer.document.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Checkpoint(offer) if offer.binding.session == session => {
            PromptExchange::Checkpoint(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::SharedView(offer) if offer.document.binding.session == session => {
            PromptExchange::SharedView(
                PromptClient {
                    client,
                    binding: offer.document.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Renewal(offer) if offer.binding.session == session => {
            PromptExchange::Renewal(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Enrollment(creation) if creation.binding.session == session => {
            PromptExchange::Enrollment(
                EnrollmentClient {
                    client,
                    binding: creation.binding,
                    rp_id: creation.rp_id.to_owned(),
                },
                creation,
            )
        }
        prompt::InitialOffer::Import(offer) if offer.binding.session == session => {
            PromptExchange::Import(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::FileCopy(offer) if offer.binding.session == session => {
            PromptExchange::FileCopy(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::CreateFile(offer) if offer.binding.session == session => {
            PromptExchange::CreateFile(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::CreateFolder(offer) if offer.binding.session == session => {
            PromptExchange::CreateFolder(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::SqliteSetup(offer) if offer.binding.session == session => {
            PromptExchange::SqliteSetup(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::SqlServerSetup(offer) if offer.binding.session == session => {
            PromptExchange::SqlServerSetup(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::PostgresSetup(offer) if offer.binding.session == session => {
            PromptExchange::PostgresSetup(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Migration(offer) if offer.binding.session == session => {
            PromptExchange::Migration(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::FolderCopy(offer) if offer.binding.session == session => {
            PromptExchange::FolderCopy(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::Share(offer) if offer.binding.session == session => {
            PromptExchange::Share(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        prompt::InitialOffer::SharedBrowse(offer) if offer.binding.session == session => {
            PromptExchange::SharedBrowse(
                PromptClient {
                    client,
                    binding: offer.binding,
                },
                offer,
            )
        }
        _ => return Err(Error::WrongResponse),
    };
    Ok(run(exchange))
}

/// One authenticated offer and at most one response on a prompt-only pipe.
pub struct PromptClient {
    client: Client,
    binding: prompt::Binding,
}

impl PromptClient {
    pub fn receive<T>(
        deadline: Instant,
        prompt_run: impl FnOnce(Self, prompt::Offer<'_>) -> T,
    ) -> Result<T, Error> {
        receive_prompt(deadline, |exchange| match exchange {
            PromptExchange::Approval(client, offer) => Ok(prompt_run(client, offer)),
            _ => Err(Error::WrongResponse),
        })?
    }

    pub fn reply(self, reply: prompt::Reply<'_>, deadline: Instant) -> Result<(), Error> {
        let mut bytes = Zeroizing::new(vec![0; prompt::MAX_REPLY_BYTES]);
        let used = prompt::encode_reply(self.binding, reply, &mut bytes).map_err(Error::Prompt)?;
        self.client.send_prompt(&bytes[..used], deadline)?;
        drop(bytes);
        // Stay live until the service has captured the sender identity.
        self.client.prompt_receipt(self.binding, deadline)
    }
}

/// Restricted enrollment prompt client. Both stages stay on the same
/// authenticated service connection.
pub struct EnrollmentClient {
    client: Client,
    binding: prompt::Binding,
    rp_id: String,
}

pub struct EnrollmentConfirmation {
    client: Client,
    binding: prompt::Binding,
}

impl EnrollmentClient {
    pub fn receive<T>(
        deadline: Instant,
        run: impl FnOnce(Self, prompt::enrollment::Creation<'_>) -> T,
    ) -> Result<T, Error> {
        receive_prompt(deadline, |exchange| match exchange {
            PromptExchange::Enrollment(client, creation) => Ok(run(client, creation)),
            _ => Err(Error::WrongResponse),
        })?
    }

    pub fn exchange_creation<T>(
        self,
        capture: Option<prompt::enrollment::Capture<'_>>,
        deadline: Instant,
        run: impl FnOnce(EnrollmentConfirmation, prompt::enrollment::Confirmation<'_>) -> T,
    ) -> Result<Option<T>, Error> {
        let mut bytes = Zeroizing::new(vec![0; prompt::enrollment::MAX_CAPTURE_BYTES]);
        let used = prompt::enrollment::encode_capture(self.binding, capture, &mut bytes)
            .map_err(Error::Prompt)?;
        self.client.send_prompt(&bytes[..used], deadline)?;
        drop(bytes);
        let Some(capture) = capture else {
            self.client.prompt_receipt(self.binding, deadline)?;
            return Ok(None);
        };
        let mut bytes = Zeroizing::new(vec![0; prompt::enrollment::MAX_CONFIRMATION_BYTES]);
        let used = self.client.read_prompt(&mut bytes, deadline)?;
        let confirmation = prompt::enrollment::decode_confirmation(self.binding, &bytes[..used])
            .map_err(Error::Prompt)?;
        if confirmation.rp_id != self.rp_id || confirmation.credential != capture.credential {
            return Err(Error::WrongResponse);
        }
        Ok(Some(run(
            EnrollmentConfirmation {
                client: self.client,
                binding: confirmation.binding,
            },
            confirmation,
        )))
    }
}

impl EnrollmentConfirmation {
    pub fn reply(self, reply: prompt::Reply<'_>, deadline: Instant) -> Result<(), Error> {
        let mut bytes = Zeroizing::new(vec![0; prompt::MAX_REPLY_BYTES]);
        let used = prompt::enrollment::encode_confirmation_reply(self.binding, reply, &mut bytes)
            .map_err(Error::Prompt)?;
        self.client.send_prompt(&bytes[..used], deadline)?;
        drop(bytes);
        self.client.prompt_receipt(self.binding, deadline)
    }
}

/// Distinguish failed discovery from a request that may already be pending.
#[derive(Debug)]
pub enum BrokerOpenError {
    BeforeSubmission(Error),
    Unconfirmed(Error),
}

impl BrokerOpenError {
    fn into_inner(self) -> Error {
        match self {
            Self::BeforeSubmission(error) | Self::Unconfirmed(error) => error,
        }
    }
}

/// Request an open using the administrator-provisioned machine identity.
/// A lost response after submission can leave the approval pending.
pub fn request_machine_database_open(
    request: broker::DatabaseOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = broker::encode_database_open(request);
    let response = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::decode_database_open_reply(request.id, &response)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

/// Probe the registered broker using the same machine and pipe identity checks as an open.
pub fn request_machine_service_status(
    id: crate::RequestId,
    deadline: Instant,
) -> Result<Result<(), crate::ErrorCode>, BrokerOpenError> {
    let request = Request {
        version: crate::PROTOCOL_VERSION,
        id,
        command: Command::Status,
    };
    let frame = wire::encode_request(&request)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply =
        exchange_broker_fixed::<{ wire::RESPONSE_BYTES }>(&frame, service, Some(&owner), deadline)?;
    let response = wire::decode_response(&reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))?;
    verify_response(&request, response)
        .map(|response| response.outcome.map(|_| ()))
        .map_err(BrokerOpenError::Unconfirmed)
}

pub fn request_machine_broker_open(
    request: broker::Open,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_broker_open(request, service, Some(&owner), deadline)
}

pub fn request_machine_application_open(
    request: broker::ApplicationOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_application_open(request, service, Some(&owner), deadline)
}

pub fn request_machine_workspace_handoff_profiles(
    request: broker::WorkspaceHandoffProfiles,
    deadline: Instant,
) -> Result<Result<broker::profiles::WorkspaceHandoffPage, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::profiles::HANDOFF_REPLY_BYTES }>(
        &broker::encode_workspace_handoff_profiles(request),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::profiles::decode_workspace_handoff_reply(request, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_workspace_handoff(
    request: broker::WorkspaceHandoff,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_workspace_handoff(request),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_workspace_handoff_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_metadata_open(
    request: broker::MetadataOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_metadata_open(request, service, Some(&owner), deadline)
}

pub fn request_machine_shared_view(
    request: broker::SharedView,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_shared_view(request),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_shared_view_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_host_snapshot(
    request: broker::Open,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_host_snapshot(request),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_host_snapshot_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_host_snapshot_control(
    request: broker::Open,
    stop: bool,
    deadline: Instant,
) -> Result<Result<broker::OpenState, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_host_snapshot_control(request, stop),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_open_status_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_folder_open(
    request: broker::FolderOpen<'_>,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let frame = broker::encode_folder_open(request)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::decode_folder_open_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_explorer_folder_open(
    request: broker::FolderOpen<'_>,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let frame = broker::encode_explorer_folder_open(request)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::decode_folder_open_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_metadata_open(
    request: broker::MetadataOpen,
    trusted_service: OwnedHandle,
    deadline: Instant,
) -> Result<broker::Reply, Error> {
    exchange_metadata_open(request, trusted_service, None, deadline)
        .map_err(BrokerOpenError::into_inner)
}

pub fn request_machine_migrated_folder_open(
    request: broker::MigratedFolderOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    request_machine_migrated_open(
        request.id,
        &broker::encode_migrated_folder_open(request),
        deadline,
    )
}

pub fn request_machine_explorer_migrated_folder_open(
    request: broker::MigratedFolderOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    request_machine_migrated_open(
        request.id,
        &broker::encode_explorer_migrated_folder_open(request),
        deadline,
    )
}

pub fn request_machine_scoped_explorer_migrated_folder_open(
    request: broker::MigratedFolderOpen,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    request_machine_migrated_open(
        request.id,
        &broker::encode_scoped_explorer_migrated_folder_open(request),
        deadline,
    )
}

pub fn request_machine_unlock_protected_folder(
    request: broker::MigratedFolderOpen,
    deadline: Instant,
) -> Result<Option<broker::Reply>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = broker::encode_unlock_protected_folder(request);
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::protected_session::decode_unlock_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_backup_destination(
    id: RequestId,
    vault: crate::VaultId,
    deadline: Instant,
) -> Result<Result<broker::protected_backup::Destination, broker::Refusal>, BrokerOpenError> {
    use broker::protected_backup::{
        DESTINATION_REPLY_BYTES, decode_destination_reply, encode_destination_request,
    };
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<DESTINATION_REPLY_BYTES>(
        &encode_destination_request(id, vault),
        service,
        Some(&owner),
        deadline,
    )?;
    decode_destination_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_session(
    id: RequestId,
    vault: crate::VaultId,
    deadline: Instant,
) -> Result<Result<broker::protected_session::State, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::protected_session::REPLY_BYTES }>(
        &broker::protected_session::encode_request(id, vault),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::protected_session::decode_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

fn request_machine_migrated_open(
    id: RequestId,
    frame: &[u8],
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(frame, service, Some(&owner), deadline)?;
    broker::decode_migrated_folder_open_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn lock_machine_sign_in(
    id: RequestId,
    deadline: Instant,
) -> Result<Result<(), broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_lock_sign_in(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_lock_sign_in_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn check_machine_migrated_folder(
    request: broker::MigratedFolderOpen,
    deadline: Instant,
) -> Result<Result<(), broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_migrated_folder_check(request),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_migrated_folder_check_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

fn exchange_metadata_open(
    request: broker::MetadataOpen,
    service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let reply = exchange_broker(
        &broker::encode_metadata_open(request),
        service,
        owner,
        deadline,
    )?;
    broker::decode_metadata_open_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_open_last_save(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    deadline: Instant,
) -> Result<Result<Option<crate::VersionId>, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_open_last_save(id, receipt),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_open_last_save_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_open_status(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    deadline: Instant,
) -> Result<Result<broker::OpenState, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_open_status(id, receipt, service, Some(&owner), deadline)
}

pub fn request_machine_observe_open(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    deadline: Instant,
) -> Result<Result<broker::OpenObservation, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::OPEN_OBSERVATION_BYTES }>(
        &broker::encode_observe_open(id, receipt),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_open_observation(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_cancel_open(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    deadline: Instant,
) -> Result<Result<broker::OpenCancellation, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_cancel_open(id, receipt, service, Some(&owner), deadline)
}

pub fn request_machine_lock_open(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    deadline: Instant,
) -> Result<Result<(), broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(
        &broker::encode_lock_open(id, receipt),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::decode_lock_open_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_cancel_open(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    service: OwnedHandle,
    deadline: Instant,
) -> Result<Result<broker::OpenCancellation, broker::Refusal>, Error> {
    exchange_cancel_open(id, receipt, service, None, deadline).map_err(BrokerOpenError::into_inner)
}

fn exchange_cancel_open(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<Result<broker::OpenCancellation, broker::Refusal>, BrokerOpenError> {
    let reply = exchange_broker(
        &broker::encode_cancel_open(id, receipt),
        service,
        owner,
        deadline,
    )?;
    broker::decode_cancel_open_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_open_status(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    service: OwnedHandle,
    deadline: Instant,
) -> Result<Result<broker::OpenState, broker::Refusal>, Error> {
    exchange_open_status(id, receipt, service, None, deadline).map_err(BrokerOpenError::into_inner)
}

fn exchange_open_status(
    id: crate::RequestId,
    receipt: broker::OpenReceipt,
    service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<Result<broker::OpenState, broker::Refusal>, BrokerOpenError> {
    let reply = exchange_broker(
        &broker::encode_open_status(id, receipt),
        service,
        owner,
        deadline,
    )?;
    broker::decode_open_status_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_activity(
    id: RequestId,
    vault: crate::VaultId,
    filter: broker::activity::Filter,
    deadline: Instant,
) -> Result<Result<broker::activity::Reply, broker::Refusal>, BrokerOpenError> {
    request_machine_activity_frame(
        id,
        &broker::activity::encode_request(id, vault, filter),
        deadline,
    )
}

pub fn request_machine_audit_delivery(
    id: RequestId,
    vault: crate::VaultId,
    deadline: Instant,
) -> Result<Result<broker::activity::Reply, broker::Refusal>, BrokerOpenError> {
    request_machine_activity_frame(
        id,
        &broker::activity::encode_delivery_request(id, vault),
        deadline,
    )
}

pub fn request_machine_policy_revision(
    id: RequestId,
    vault: crate::VaultId,
    deadline: Instant,
) -> Result<Result<broker::domain_review::Revision, broker::Refusal>, BrokerOpenError> {
    use broker::domain_review;
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ domain_review::REVISION_REPLY_BYTES }>(
        &domain_review::encode_revision_request(id, vault),
        service,
        Some(&owner),
        deadline,
    )?;
    domain_review::decode_revision_reply(id, vault, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_domain_review(
    id: RequestId,
    request: broker::domain_review::Request,
    deadline: Instant,
) -> Result<Result<broker::domain_review::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::domain_review::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    request
        .decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_managed_review(
    id: RequestId,
    request: broker::managed_review::Request,
    deadline: Instant,
) -> Result<Result<Option<broker::managed_review::Page>, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::managed_review::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    request
        .decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

fn request_machine_activity_frame(
    id: RequestId,
    frame: &[u8],
    deadline: Instant,
) -> Result<Result<broker::activity::Reply, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::activity::REPLY_BYTES }>(
        frame,
        service,
        Some(&owner),
        deadline,
    )?;
    broker::activity::decode_reply(id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_local_vaults(
    id: crate::RequestId,
    after: Option<crate::VaultId>,
    deadline: Instant,
) -> Result<Result<broker::catalog::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::catalog::REPLY_BYTES }>(
        &broker::catalog::encode_request(id, after),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::catalog::decode_reply(id, after, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_policy(
    id: RequestId,
    request: broker::protected_policy::Request,
    deadline: Instant,
) -> Result<Result<Option<broker::protected_policy::Row>, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::protected_policy::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::protected_policy::decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_policy_edit(
    id: RequestId,
    request: broker::protected_policy::EditRequest<'_>,
    deadline: Instant,
) -> Result<Result<broker::restore::State, broker::Refusal>, BrokerOpenError> {
    let frame = request
        .encode(id)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    let ticket = match request.action {
        broker::protected_policy::EditAction::Start(_) => id,
        broker::protected_policy::EditAction::Status(ticket) => ticket,
    };
    broker::restore::decode_receipt(id, ticket, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_setup_collections(
    id: crate::RequestId,
    request: broker::catalog::SetupRequest,
    deadline: Instant,
) -> Result<Result<broker::catalog::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::catalog::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    request
        .decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_hosting(
    id: RequestId,
    request: broker::protected_hosting::Request,
    deadline: Instant,
) -> Result<Result<broker::protected_hosting::Status, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::RESPONSE_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::protected_hosting::decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_hosted_connections(
    id: RequestId,
    request: broker::share_recipients::HostedConnections,
    deadline: Instant,
) -> Result<Result<broker::share_recipients::ConnectionCounts, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::RESPONSE_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::share_recipients::decode_connections(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_share_source(
    id: RequestId,
    request: broker::protected_hosting::SourceRequest<'_>,
    deadline: Instant,
) -> Result<Result<ResourceId, broker::Refusal>, BrokerOpenError> {
    let request = request
        .encode(id)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::RESPONSE_BYTES }>(
        &request,
        service,
        Some(&owner),
        deadline,
    )?;
    broker::protected_hosting::decode_source_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_share_recipients(
    id: RequestId,
    request: broker::share_recipients::Request,
    deadline: Instant,
) -> Result<Result<broker::catalog::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::catalog::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    request
        .decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_app_review(
    id: RequestId,
    request: broker::app_review::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::app_review::Reply, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let request_frame = request
        .encode(id)
        .map_err(|error| BrokerOpenError::BeforeSubmission(Error::Frame(error)))?;
    let frame = exchange_broker_fixed::<{ broker::app_review::REPLY_BYTES }>(
        &request_frame,
        service,
        Some(&owner),
        deadline,
    )?;
    request
        .decode_reply(id, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_resources(
    id: crate::RequestId,
    request: broker::resources::Request,
    deadline: Instant,
) -> Result<Result<broker::resources::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_resources(id, request, service, Some(&owner), deadline, false)
}

pub fn request_machine_metadata_resources(
    id: crate::RequestId,
    request: broker::resources::Request,
    deadline: Instant,
) -> Result<Result<broker::resources::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    exchange_resources(id, request, service, Some(&owner), deadline, true)
}

pub fn request_machine_database_resources(
    id: crate::RequestId,
    request: broker::resources::Request,
    access: crate::database::Access,
    deadline: Instant,
) -> Result<Result<broker::resources::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::resources::REPLY_BYTES }>(
        &request.encode_database(id, access),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::resources::decode_database_reply(id, request, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_profiles(
    id: crate::RequestId,
    request: broker::profiles::Request,
    deadline: Instant,
) -> Result<Result<broker::profiles::Page, broker::Refusal>, BrokerOpenError> {
    request_profiles_for(id, request, deadline, false)
}

pub fn request_machine_metadata_profiles(
    id: crate::RequestId,
    request: broker::profiles::Request,
    deadline: Instant,
) -> Result<Result<broker::profiles::Page, broker::Refusal>, BrokerOpenError> {
    request_profiles_for(id, request, deadline, true)
}

fn request_profiles_for(
    id: crate::RequestId,
    request: broker::profiles::Request,
    deadline: Instant,
    metadata: bool,
) -> Result<Result<broker::profiles::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let request_frame = if metadata {
        request.encode_metadata(id)
    } else {
        request.encode(id)
    };
    let frame = exchange_broker_fixed::<{ broker::profiles::REPLY_BYTES }>(
        &request_frame,
        service,
        Some(&owner),
        deadline,
    )?;
    let reply = if metadata {
        broker::profiles::decode_metadata_reply(id, request, &frame)
    } else {
        broker::profiles::decode_reply(id, request, &frame)
    };
    reply.map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_shared_profiles(
    id: crate::RequestId,
    request: broker::profiles::Request,
    deadline: Instant,
) -> Result<Result<broker::profiles::Page, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::profiles::REPLY_BYTES }>(
        &request.encode_shared(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::profiles::decode_shared_reply(id, request, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_shared_browse(
    id: crate::RequestId,
    request: broker::shared_browse::Request,
    deadline: Instant,
) -> Result<Result<broker::shared_browse::Reply, broker::Refusal>, BrokerOpenError> {
    let (service, owner) = pin_machine_broker(deadline)?;
    let frame = exchange_broker_fixed::<{ broker::shared_browse::REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::shared_browse::decode_reply(id, request, &frame)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

pub fn request_broker_resources(
    id: crate::RequestId,
    request: broker::resources::Request,
    service: OwnedHandle,
    deadline: Instant,
) -> Result<Result<broker::resources::Page, broker::Refusal>, Error> {
    exchange_resources(id, request, service, None, deadline, false)
        .map_err(BrokerOpenError::into_inner)
}

fn exchange_resources(
    id: crate::RequestId,
    request: broker::resources::Request,
    service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
    metadata: bool,
) -> Result<Result<broker::resources::Page, broker::Refusal>, BrokerOpenError> {
    let request_frame = if metadata {
        request.encode_metadata(id)
    } else {
        request.encode(id)
    };
    let frame = exchange_broker_fixed::<{ broker::resources::REPLY_BYTES }>(
        &request_frame,
        service,
        owner,
        deadline,
    )?;
    let reply = if metadata {
        broker::resources::decode_metadata_reply(id, request, &frame)
    } else {
        broker::resources::decode_reply(id, request, &frame)
    };
    reply.map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

/// Request or query a device association using the installed service identity.
pub fn request_machine_association(
    id: crate::RequestId,
    command: broker::Association<'_>,
    deadline: Instant,
) -> Result<Result<broker::AssociationState, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::encode_association(id, command)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::decode_association_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

/// Locate the protected helper image and owner through the running local service.
pub fn presence_helper_installation(
    deadline: Instant,
) -> Result<(std::path::PathBuf, String), Error> {
    let (bytes, digest) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    let path = Path::new(record.executable);
    discovery::pin_release(
        &InstalledService {
            executable: path,
            owner_sid: record.owner_sid,
        },
        digest,
        deadline,
    )?;
    Ok((path.to_owned(), record.owner_sid.to_owned()))
}

pub fn presence_helper_pipe(ticket: crate::RequestId) -> String {
    format!(
        r"\\.\pipe\Mexasafe.Presence.{:032x}",
        u128::from_be_bytes(ticket.0)
    )
}

/// Present one HID handle number from an elevated helper. The server verifies
/// the source process before duplicating the handle. No handle is inherited.
pub fn send_presence_device(
    ticket: crate::RequestId,
    deadline: Instant,
    open_device: impl FnOnce(&str) -> Result<OwnedHandle, Error>,
) -> Result<(), Error> {
    let (bytes, digest) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    let (service, owner) = discovery::pin_release(
        &InstalledService {
            executable: Path::new(record.executable),
            owner_sid: record.owner_sid,
        },
        digest,
        deadline,
    )?;
    let name = presence_helper_pipe(ticket);
    let client = loop {
        match Client::connect_authenticated(
            &name,
            service.try_clone().map_err(Error::Io)?,
            SECURITY_IDENTIFICATION,
            deadline,
        ) {
            Err(Error::Io(error)) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                wait(deadline)?
            }
            result => break result?,
        }
    };
    let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
    owner.check_pipe(pipe)?;
    write_message(pipe, &[1], deadline)?;
    let mut instance = [0; 3 * broker::MAX_DEVICE_INSTANCE_UNITS];
    let used = read_message(pipe, &mut instance, deadline)?;
    client.verify_server(pipe)?;
    let instance = std::str::from_utf8(&instance[..used]).map_err(|_| Error::WrongResponse)?;
    let device = open_device(instance)?;
    let handle = device.as_raw_handle() as usize as u64;
    write_message(pipe, &handle.to_le_bytes(), deadline)?;
    let mut reply = [0];
    if read_message(pipe, &mut reply, deadline)? != 1 || reply != [1] {
        return Err(Error::WrongResponse);
    }
    client.verify_server(pipe)
}

pub fn request_machine_enrollment(
    id: crate::RequestId,
    command: broker::enrollment::Request,
    deadline: Instant,
) -> Result<Result<broker::enrollment::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::enrollment::encode_request(id, command)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::enrollment::decode_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

/// Submit confirmed recovery or query its ticket through the pinned local service.
pub fn request_machine_recovery(
    id: crate::RequestId,
    command: broker::recovery::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::recovery::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let (service, owner) = pin_machine_broker(deadline)?;
    let mut frame = Zeroizing::new([0; broker::recovery::MAX_REQUEST_BYTES]);
    let used = broker::recovery::encode_request(id, command, &mut frame)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let reply = exchange_broker(&frame[..used], service, Some(&owner), deadline)?;
    broker::recovery::decode_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_restore(
    id: crate::RequestId,
    request: broker::restore::Request,
    deadline: Instant,
) -> Result<Result<broker::restore::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::restore::encode_request(id, request)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::restore::decode_reply(id, request, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_backup(
    id: crate::RequestId,
    request: broker::protected_backup::Request,
    deadline: Instant,
) -> Result<Result<broker::restore::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = request
        .encode(id)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::protected_backup::decode_reply(id, request, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_release(
    id: crate::RequestId,
    request: broker::protected_release::Request,
    deadline: Instant,
) -> Result<Result<broker::protected_release::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = request
        .encode(id)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::protected_release::decode_reply(id, request, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_protected_history(
    id: crate::RequestId,
    request: broker::protected_history::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::protected_history::Reply, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    use broker::protected_history::{self, Action, Reply};
    let frame = protected_history::encode_request(id, request)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    match request.action {
        Action::Browse { .. } => {
            let reply = exchange_broker_fixed::<{ protected_history::CONTENT_BYTES }>(
                &frame,
                service,
                Some(&owner),
                deadline,
            )?;
            protected_history::decode_contents(id, &reply).map(|result| result.map(Reply::Contents))
        }
        Action::List { .. } => {
            let reply = exchange_broker_fixed::<{ protected_history::MAX_REPLY_BYTES }>(
                &frame,
                service,
                Some(&owner),
                deadline,
            )?;
            protected_history::decode_page(id, &reply).map(|result| result.map(Reply::History))
        }
        action => {
            let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
            protected_history::decode_restore_reply(id, action, &reply)
                .map(|result| result.map(Reply::Restore))
        }
    }
    .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_delete(
    id: crate::RequestId,
    request: broker::delete::Request,
    deadline: Instant,
) -> Result<Result<broker::delete::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::delete::encode_request(id, request)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::delete::decode_reply(id, request, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_import(
    id: crate::RequestId,
    command: broker::import::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::import::State, broker::Refusal>, BrokerOpenError> {
    request_machine_setup(broker::import::Kind::Document, id, command, deadline)
}

pub fn request_machine_export(
    id: crate::RequestId,
    command: broker::export::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::export::Receipt, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = Zeroizing::new(
        broker::export::encode_request(id, command)
            .map_err(|error| BeforeSubmission(Error::Frame(error)))?,
    );
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::export::decode_reply(id, command, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_file_copy(
    id: crate::RequestId,
    command: broker::file_copy::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::file_copy::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = Zeroizing::new(
        broker::file_copy::encode_request(id, command)
            .map_err(|error| BeforeSubmission(Error::Frame(error)))?,
    );
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::file_copy::decode_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_setup(
    kind: broker::import::Kind,
    id: crate::RequestId,
    command: broker::import::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::import::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let (service, owner) = pin_machine_broker(deadline)?;
    let mut frame = Zeroizing::new([0; broker::import::MAX_REQUEST_BYTES]);
    let used = broker::import::encode_setup_request(kind, id, command, &mut frame)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let reply = exchange_broker(&frame[..used], service, Some(&owner), deadline)?;
    broker::import::decode_setup_reply(kind, id, &reply)
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_share(
    id: crate::RequestId,
    command: broker::share::Request,
    deadline: Instant,
) -> Result<Result<broker::share::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::share::encode_request(id, command)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker(&frame, service, Some(&owner), deadline)?;
    broker::share::decode_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_inventory(
    id: crate::RequestId,
    command: broker::inventory::Request<'_>,
    deadline: Instant,
) -> Result<Result<broker::inventory::State, broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let frame = broker::inventory::encode_request(id, command)
        .map_err(|error| BeforeSubmission(Error::Frame(error)))?;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::inventory::REPLY_BYTES }>(
        &frame,
        service,
        Some(&owner),
        deadline,
    )?;
    broker::inventory::decode_reply(id, &reply).map_err(|error| Unconfirmed(Error::Frame(error)))
}

pub fn request_machine_inventory_report(
    id: crate::RequestId,
    request: broker::inventory::ReportRequest,
    deadline: Instant,
) -> Result<Result<(usize, Vec<u8>), broker::Refusal>, BrokerOpenError> {
    use BrokerOpenError::Unconfirmed;
    let (service, owner) = pin_machine_broker(deadline)?;
    let reply = exchange_broker_fixed::<{ broker::inventory::REPORT_REPLY_BYTES }>(
        &request.encode(id),
        service,
        Some(&owner),
        deadline,
    )?;
    broker::inventory::decode_report_reply(id, request, &reply)
        .map(|result| result.map(|chunk| (chunk.total, chunk.bytes.to_vec())))
        .map_err(|error| Unconfirmed(Error::Frame(error)))
}

fn pin_machine_broker(
    deadline: Instant,
) -> Result<(OwnedHandle, discovery::OwnerSid), BrokerOpenError> {
    use BrokerOpenError::BeforeSubmission;
    check_deadline(deadline).map_err(BeforeSubmission)?;
    let (bytes, digest) = installation::load().map_err(BeforeSubmission)?;
    let record =
        crate::installation::decode(&bytes).ok_or(BeforeSubmission(Error::InvalidInstallation))?;
    discovery::pin_release(
        &InstalledService {
            executable: std::path::Path::new(record.executable),
            owner_sid: record.owner_sid,
        },
        digest,
        deadline,
    )
    .map_err(BeforeSubmission)
}

/// Discover the registered local service from trusted installation policy and
/// request a protected open. A lost reply can leave a request pending.
pub fn request_installed_broker_open(
    request: broker::Open,
    installation: &InstalledService<'_>,
    deadline: Instant,
) -> Result<broker::Reply, Error> {
    let (service, owner) = discovery::pin(installation, deadline)?;
    exchange_broker_open(request, service, Some(&owner), deadline)
        .map_err(BrokerOpenError::into_inner)
}

/// Request an open when a trusted out-of-band launch already supplied the
/// service process handle. Installed clients use discovery instead.
pub fn request_broker_open(
    request: broker::Open,
    trusted_service: OwnedHandle,
    deadline: Instant,
) -> Result<broker::Reply, Error> {
    exchange_broker_open(request, trusted_service, None, deadline)
        .map_err(BrokerOpenError::into_inner)
}

pub fn request_application_open(
    request: broker::ApplicationOpen,
    trusted_service: OwnedHandle,
    deadline: Instant,
) -> Result<broker::Reply, Error> {
    exchange_application_open(request, trusted_service, None, deadline)
        .map_err(BrokerOpenError::into_inner)
}

fn exchange_application_open(
    request: broker::ApplicationOpen,
    trusted_service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let reply = exchange_broker(
        &broker::encode_application_open(request),
        trusted_service,
        owner,
        deadline,
    )?;
    broker::decode_application_open_reply(request.open.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

fn exchange_broker_open(
    request: broker::Open,
    trusted_service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<broker::Reply, BrokerOpenError> {
    let reply = exchange_broker(
        &broker::encode_open(request),
        trusted_service,
        owner,
        deadline,
    )?;
    broker::decode_reply(request.id, &reply)
        .map_err(|error| BrokerOpenError::Unconfirmed(Error::Frame(error)))
}

fn exchange_broker(
    frame: &[u8],
    trusted_service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<[u8; broker::RESPONSE_BYTES], BrokerOpenError> {
    exchange_broker_fixed(frame, trusted_service, owner, deadline)
}

fn exchange_broker_fixed<const N: usize>(
    frame: &[u8],
    trusted_service: OwnedHandle,
    owner: Option<&discovery::OwnerSid>,
    deadline: Instant,
) -> Result<[u8; N], BrokerOpenError> {
    use BrokerOpenError::{BeforeSubmission, Unconfirmed};
    let client = Client::connect_authenticated(
        broker::PIPE_NAME,
        trusted_service,
        SECURITY_IMPERSONATION,
        deadline,
    )
    .map_err(BeforeSubmission)?;
    let pipe = client
        .pipe
        .as_ref()
        .ok_or(BeforeSubmission(Error::Closed))?;
    if let Some(owner) = owner {
        owner.check_pipe(pipe).map_err(BeforeSubmission)?;
    }
    // The server can impersonate only after reading a message. Authenticate
    // the endpoint against the original live service before the first write.
    client.verify_server(pipe).map_err(BeforeSubmission)?;
    write_message(pipe, frame, deadline).map_err(Unconfirmed)?;
    let mut bytes = [0; N];
    let used = read_message(pipe, &mut bytes, deadline).map_err(Unconfirmed)?;
    client.verify_server(pipe).map_err(Unconfirmed)?;
    if used != bytes.len() {
        return Err(Unconfirmed(Error::Frame(wire::DecodeError::InvalidLength)));
    }
    Ok(bytes)
}

fn service_pid(service: &OwnedHandle) -> Result<u32, Error> {
    // SAFETY: the owned process handle remains live during the query.
    let pid = unsafe { GetProcessId(service.as_raw_handle()) };
    if pid == 0 {
        return Err(last_error());
    }
    Ok(pid)
}

fn verify_response(request: &Request, response: Response) -> Result<Response, Error> {
    if response.id != request.id {
        return Err(Error::WrongResponse);
    }
    if let Ok(success) = response.outcome {
        let expected = match request.command {
            Command::Status => success == Success::ServiceResponding,
            Command::Lock { .. } => success == Success::RevocationStarted,
            Command::CheckAccess { .. } => success == Success::AccessAllowed,
            Command::SessionStatus { .. } => {
                matches!(success, Success::AwaitingApproval | Success::SessionActive)
            }
        };
        if !expected {
            return Err(Error::WrongResponse);
        }
    }
    Ok(response)
}

fn valid_address(name: &str) -> bool {
    address_suffix(name).is_some()
}

fn connect_pipe(
    name: &str,
    level: FILE_FLAGS_AND_ATTRIBUTES,
    deadline: Instant,
) -> Result<OwnedHandle, Error> {
    let name = wide(name);
    loop {
        check_deadline(deadline)?;
        // SAFETY: a terminated local name and no inheritable attributes.
        // The caller authenticates the endpoint before sending any message.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                PIPE_CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | level,
                null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            // SAFETY: successful CreateFileW returns a new owned handle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(raw) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(Error::Io(error));
        }
        wait(deadline)?;
    }
}

fn require_message_client(pipe: &OwnedHandle) -> Result<(), Error> {
    let mut flags = 0;
    // SAFETY: this client handle is owned and the flags output is writable.
    if unsafe {
        GetNamedPipeInfo(
            pipe.as_raw_handle(),
            &mut flags,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    if flags & (PIPE_SERVER_END | PIPE_TYPE_MESSAGE) != PIPE_TYPE_MESSAGE {
        return Err(Error::WrongEndpoint);
    }
    Ok(())
}

fn require_live(service: &OwnedHandle) -> Result<(), Error> {
    // SAFETY: the owned handle is kept alive. Zero timeout polls signal state.
    match unsafe { WaitForSingleObject(service.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => Ok(()),
        WAIT_FAILED => Err(last_error()),
        _ => Err(Error::ServiceExited),
    }
}

fn write_message(pipe: &OwnedHandle, frame: &[u8], deadline: Instant) -> Result<(), Error> {
    loop {
        check_deadline(deadline)?;
        let mut written = 0;
        // SAFETY: this synchronous nonblocking handle retains neither pointer.
        let ok = unsafe {
            WriteFile(
                pipe.as_raw_handle(),
                frame.as_ptr(),
                frame.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        match written as usize {
            n if n == frame.len() => return Ok(()),
            0 => wait(deadline)?,
            _ => return Err(Error::PartialMessage),
        }
    }
}

fn read_response(pipe: &OwnedHandle, deadline: Instant) -> Result<Response, Error> {
    let mut frame = [0; wire::RESPONSE_BYTES];
    let used = read_message(pipe, &mut frame, deadline)?;
    wire::decode_response(&frame[..used]).map_err(Error::Frame)
}

fn read_message(pipe: &OwnedHandle, frame: &mut [u8], deadline: Instant) -> Result<usize, Error> {
    loop {
        check_deadline(deadline)?;
        let mut count = 0;
        // SAFETY: the fixed buffer and count remain writable for synchronous
        // nonblocking ReadFile. Neither pointer is retained.
        let ok = unsafe {
            ReadFile(
                pipe.as_raw_handle(),
                frame.as_mut_ptr(),
                frame.len() as u32,
                &mut count,
                null_mut(),
            )
        };
        if ok != 0 {
            let count = count as usize;
            if count == 0 || count > frame.len() {
                return Err(Error::PartialMessage);
            }
            return Ok(count);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == ERROR_NO_DATA as i32 => wait(deadline)?,
            Some(code) if code == ERROR_MORE_DATA as i32 => return Err(Error::PartialMessage),
            _ => return Err(Error::Io(error)),
        }
    }
}

fn check_deadline(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Deadline)
    } else {
        Ok(())
    }
}

fn wait(deadline: Instant) -> Result<(), Error> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?;
    thread::sleep(remaining.min(RETRY));
    Ok(())
}

fn last_error() -> Error {
    Error::Io(io::Error::last_os_error())
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer is an owned Windows LocalAlloc allocation.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_must_be_the_exact_local_endpoint_name() {
        let correct = format!("{PIPE_PREFIX}0123456789abcdef0123456789abcdef");
        assert!(valid_address(&correct));
        assert!(!valid_address(&correct.replace(r"\\.\", r"\\remote\")));
        assert!(!valid_address(&format!("{correct}\\alt")));
        assert!(!valid_address(&correct.to_ascii_uppercase()));
        assert!(!valid_address(&correct[..correct.len() - 1]));
    }
}
