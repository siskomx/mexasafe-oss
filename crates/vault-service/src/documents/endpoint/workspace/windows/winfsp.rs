//! Broker-side authority for a private WinFsp mount.

use std::{io, os::windows::io::BorrowedHandle, sync::Arc};

use super::super::ProviderReadBuffer;
use super::{
    Coordinator, Data, Error, ExecutionIdentity, FileHandle, Mutation, NativeOpen, OpenError,
    OpenResult, Reply, Request, WindowsWorkspace,
};

#[allow(unsafe_code)]
pub mod native;

/// The native dispatcher supplies the identity from one provider callback.
#[derive(Clone, Copy)]
pub struct OpenOrigin<'a> {
    pub pid: u32,
    pub effective_token: BorrowedHandle<'a>,
    pub(super) request_arrival: u64,
}

/// The provider retains this context privately for one OS open. File contexts
/// are namespace-scoped by the broker and cannot be replayed on another mount.
pub struct OpenFile(FileHandle);

pub enum FileRequest<'a> {
    Read {
        offset: u64,
        buffer: ProviderReadBuffer<'a>,
    },
    Write {
        offset: i64,
        bytes: &'a [u8],
    },
    Inspect,
    Resize {
        length: u64,
    },
    CheckAllocation {
        length: u64,
    },
    Rename {
        destination: &'a str,
        replace_existing: bool,
    },
    SetDelete {
        delete: bool,
    },
    Flush,
}

pub struct WinFspWorkspace {
    authority: Arc<Coordinator>,
    workspace: WindowsWorkspace,
    diagnostics: Option<native::DeliveryDiagnostics>,
    collection_files: native::CollectionFiles,
}

impl WinFspWorkspace {
    pub fn new(authority: Arc<Coordinator>, workspace: WindowsWorkspace) -> Self {
        Self {
            authority,
            diagnostics: native::DeliveryDiagnostics::for_workspace(&workspace),
            workspace,
            collection_files: native::CollectionFiles::default(),
        }
    }

    fn verify_open(&mut self, origin: OpenOrigin<'_>) -> Result<ExecutionIdentity, Error> {
        let caller = self
            .workspace
            .peer
            .identify_winfsp_open(origin.pid, origin.effective_token, origin.request_arrival)
            .map_err(Error::Origin)?;
        self.verify_native_initial_modules(origin.pid)?;
        Ok(caller)
    }

    fn verify_native_initial_modules(&mut self, request_pid: u32) -> Result<(), Error> {
        // A prestarted helper can reach the mount while the parent is still suspended.
        if self.workspace.initial_modules.is_some()
            && request_pid != self.workspace.peer.winfsp_diagnostic_pid()
        {
            return Err(Error::RequiredModuleUnavailable);
        }
        self.workspace.verify_initial_modules(&self.authority)
    }

    /// Verify the origin even for metadata probes made as part of a create.
    pub fn lookup(
        &mut self,
        origin: OpenOrigin<'_>,
        check: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<(), Error> {
        let caller = self.verify_open(origin)?;
        self.dispatch(caller, Request::ListRoot, check, send)?;
        Ok(())
    }

    pub fn open(
        &mut self,
        origin: OpenOrigin<'_>,
        request: NativeOpen<'_>,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(OpenFile, OpenResult), Error> {
        let caller = self.verify_open(origin)?;
        let request = self.check_replacement_access(caller, request)?;
        match self.dispatch(caller, Request::Open(request), check, |_| Ok(()))? {
            Reply::Opened { file, outcome } => Ok((OpenFile(file), outcome)),
            _ => Err(Error::InvalidOpen),
        }
    }

    /// Office and ReplaceFile request security access to preserve the broker descriptor.
    /// The native provider only accepts idempotent security updates.
    fn check_replacement_access<'a>(
        &self,
        caller: ExecutionIdentity,
        mut request: NativeOpen<'a>,
    ) -> Result<NativeOpen<'a>, Error> {
        use windows_sys::{
            Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN},
            Win32::Storage::FileSystem::{FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER},
        };
        let preserve = WRITE_DAC | WRITE_OWNER;
        if request.desired_access & preserve != 0 {
            let replacement_draft = request.disposition == FILE_CREATE
                && request.desired_access & (FILE_WRITE_DATA | WRITE_OWNER) == FILE_WRITE_DATA;
            if request.disposition != FILE_OPEN && !replacement_draft {
                return Err(Error::UnsupportedOpen);
            }
            self.authorize_descriptor_preservation(caller)?;
            request.desired_access &= !preserve;
        }
        Ok(request)
    }

    fn authorize_descriptor_preservation(&self, caller: ExecutionIdentity) -> Result<(), Error> {
        self.authority
            .authorize_edit(caller, self.workspace.target())
            .map(|_| ())
            .map_err(|error| Error::Workspace(super::DocumentError::Authority(error).into()))
    }

    pub fn file(
        &mut self,
        context: &OpenFile,
        operation: FileRequest<'_>,
        check: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        let file = context.0;
        let caller = self
            .workspace
            .peer
            .live_execution()
            .map_err(Error::Origin)?;
        let request = match operation {
            FileRequest::Read { offset, buffer } => Request::ReadNative {
                file,
                offset,
                buffer,
            },
            FileRequest::Write { offset, bytes } => Request::Write {
                file,
                offset,
                bytes,
                return_position: false,
            },
            FileRequest::Inspect => Request::InspectState { file },
            FileRequest::Resize { length } => Request::Mutate(Mutation::Resize {
                handle: file,
                length,
            }),
            FileRequest::CheckAllocation { length } => Request::CheckWriteRange {
                file,
                offset: 0,
                length,
            },
            FileRequest::Rename {
                destination,
                replace_existing,
            } if self.workspace.shared.is_none()
                && self.workspace.workspace.as_ref().is_some_and(|workspace| {
                    super::super::resolve(&workspace.open_files, workspace.namespace, file)
                        .is_ok_and(|opened| {
                            workspace.edit.as_ref().is_some_and(|edit| {
                                edit.primary_stream_id() == Some(opened.stream)
                                    && matches!(edit.is_primary_name(destination), Ok(false))
                            })
                        })
                }) =>
            {
                Request::Mutate(Mutation::StagePrimaryBackup {
                    handle: file,
                    destination,
                    replace_existing,
                })
            }
            FileRequest::Rename {
                destination,
                replace_existing,
            } => Request::Mutate(Mutation::RenameTemporary {
                handle: file,
                destination,
                replace_existing,
            }),
            FileRequest::SetDelete { delete } => {
                Request::Mutate(Mutation::SetTemporaryDisposition {
                    handle: file,
                    delete,
                })
            }
            FileRequest::Flush => Request::Flush { file },
        };
        self.dispatch(caller, request, check, send)
    }

    pub fn close(&mut self, context: OpenFile) -> Result<(), Error> {
        self.workspace.release_file(context.0)
    }

    fn dispatch(
        &mut self,
        caller: ExecutionIdentity,
        request: Request<'_>,
        check: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        check().map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        self.workspace.acknowledged_version = None;
        let reply = self
            .workspace
            .dispatch_bound(&self.authority, caller, request, check, send)?;
        if let Some((caller, version)) = self.workspace.acknowledged_version.take() {
            check().map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
            self.workspace
                .acknowledge_delivery(&self.authority, caller, version)
                .map_err(|error| {
                    Error::Workspace(OpenError::Document(super::DocumentError::Authority(error)))
                })?;
            self.workspace.delivered = true;
        }
        Ok(reply)
    }
}
