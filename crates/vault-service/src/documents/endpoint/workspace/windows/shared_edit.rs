//! Publish an editable workspace to its authoritative host.

use std::{
    io::{self, Read, Write},
    path::PathBuf,
};

use vault_protocol::{
    VersionId,
    document::{MAX_CONTENT_BYTES, edit_buffer::EditBuffer, edit_workspace::EditWorkspace},
};
use zeroize::Zeroizing;

use super::super::{OpenFile, resolve};
use super::{
    Coordinator, DocumentError, DocumentTarget, Error, ExecutionIdentity, FileHandle,
    NamedWorkspace, OpenError, RevokeReason, WorkspaceError,
};
use crate::{
    coordinator::SavePause,
    documents::endpoint::{AdapterStage, private_encrypted_stage},
    sharing::{ExchangeError, SharedDocumentMonitor, StagedSharedSnapshot},
};

pub(super) struct SharedWorkspace {
    pub monitor: SharedDocumentMonitor,
    pub directory: Option<PathBuf>,
    pub startup_scratch: bool,
}

pub(super) struct SharedStaging {
    pub(super) workspace: NamedWorkspace,
    pub(super) shared: SharedWorkspace,
    pub(super) version: VersionId,
    pub(super) capacity: u64,
    pub(super) budget: u64,
}

impl SharedWorkspace {
    pub(super) fn prepare(
        name: &str,
        snapshot: StagedSharedSnapshot,
        startup_scratch: bool,
    ) -> Result<SharedStaging, Error> {
        let StagedSharedSnapshot {
            target,
            caller,
            metadata,
            stage,
            monitor,
            edit_directory,
            byte_limit,
        } = snapshot;
        if metadata.version.0 == [0; 16] {
            return Err(Error::InvalidBinding);
        }
        let capacity = if edit_directory.is_some() {
            byte_limit
        } else {
            metadata.length
        };
        let budget = if edit_directory.is_some() {
            super::super::edit_workspace_budget(capacity, startup_scratch)
        } else {
            u64::from(capacity)
        };
        let capacity = u64::from(capacity);
        let setup = (|| {
            if let Some(directory) = edit_directory.clone() {
                let mut edit = EditWorkspace::with_buffers(
                    target.session,
                    metadata.version,
                    name,
                    budget,
                    move |limit| {
                        EditBuffer::with_storage(
                            limit,
                            crate::documents::endpoint::private_encrypted_stage(&directory)?,
                        )
                    },
                )?;
                edit.stage_primary(u64::from(metadata.length), capacity, stage)?;
                Ok(edit)
            } else {
                let mut edit = EditWorkspace::new(target.session, metadata.version, name, budget)?;
                edit.install_initialized_primary(EditBuffer::from_initialized_storage(
                    u64::from(metadata.length),
                    stage,
                )?)?;
                Ok(edit)
            }
        })();
        let edit = setup.map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        let workspace =
            NamedWorkspace::from_edit(target, caller, edit).map_err(Error::Workspace)?;
        Ok(SharedStaging {
            workspace,
            shared: Self {
                monitor,
                directory: edit_directory,
                startup_scratch,
            },
            version: metadata.version,
            capacity,
            budget,
        })
    }

    pub fn flush(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        file: FileHandle,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Option<VersionId>, WorkspaceError> {
        workspace.check_owner(caller)?;
        let file = resolve(&workspace.open_files, workspace.namespace, file)
            .and_then(OpenFile::writable)
            .map_err(OpenError::Delivery)?;
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let base = edit.binding().1;
        authority
            .authorize_edit_version(caller, workspace.target, base)
            .map_err(DocumentError::Authority)?;
        let info = edit.stream_info(file).map_err(OpenError::Delivery)?;
        if edit.primary_stream_id() != Some(info.id) || !workspace.dirty {
            return Ok(None);
        }
        let primary = edit.primary_mut().map_err(OpenError::Delivery)?;
        let version = self.publish(authority, caller, workspace.target, base, primary, check)?;
        edit.committed(version, true);
        workspace.dirty = false;
        Ok(Some(version))
    }

    pub fn replace(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        source: vault_protocol::document::edit_workspace::StreamId,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<VersionId, WorkspaceError> {
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let base = edit.binding().1;
        let replacement = edit
            .prepare_primary_replacement(source)
            .map_err(OpenError::Delivery)?;
        let version = self.publish(
            authority,
            caller,
            workspace.target,
            base,
            replacement.buffer(),
            check,
        )?;
        replacement.promote();
        edit.committed(version, true);
        workspace.dirty = false;
        Ok(version)
    }

    fn publish(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        base: VersionId,
        buffer: &EditBuffer,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<VersionId, WorkspaceError> {
        let directory = self
            .directory
            .as_ref()
            .ok_or(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()))?;
        let require_current = || {
            check()?;
            authority
                .authorize_edit_version(caller, target, base)
                .map_err(|_| io::ErrorKind::PermissionDenied.into())
        };
        require_current().map_err(OpenError::Delivery)?;
        // Shared saves are bounded 32-bit transfers.
        let length = u32::try_from(buffer.len())
            .map_err(|_| OpenError::Delivery(io::ErrorKind::FileTooLarge.into()))?;
        let staged = (|| {
            let mut stage = private_encrypted_stage(directory)?;
            let mut read = buffer.reader();
            let mut remaining = buffer.len() as usize;
            let mut chunk = Zeroizing::new(vec![0; remaining.min(MAX_CONTENT_BYTES)]);
            while remaining > 0 {
                require_current()?;
                let count = remaining.min(chunk.len());
                read.read_exact(&mut chunk[..count])?;
                stage.write_all(&chunk[..count])?;
                remaining -= count;
            }
            require_current()?;
            stage.finish()
        })()
        .map_err(OpenError::Delivery)?;
        match self
            .monitor
            .save_workspace(base, length, staged, &require_current)
        {
            Ok(version) => {
                if let Err(error) = self
                    .monitor
                    .record_workspace_save(authority, caller, target, base, version)
                {
                    self.monitor.close();
                    let _ = authority.revoke(target.session, RevokeReason::IsolationFailed);
                    return Err(DocumentError::Authority(error).into());
                }
                authority.report_save_pause(caller, target, None);
                Ok(version)
            }
            Err(ExchangeError::Document(DocumentError::TooLarge)) => {
                Err(DocumentError::TooLarge.into())
            }
            Err(ExchangeError::Document(DocumentError::SaveBusy)) => {
                authority.report_save_pause(caller, target, Some(SavePause::VaultBusy));
                Err(DocumentError::SaveBusy.into())
            }
            Err(ExchangeError::Document(DocumentError::StaleVersion)) => {
                let _ = authority.revoke(target.session, RevokeReason::DocumentVersionChanged);
                Err(DocumentError::StaleVersion.into())
            }
            Err(ExchangeError::SaveUnconfirmed) => {
                let _ = authority.revoke(target.session, RevokeReason::DocumentSaveUnconfirmed);
                Err(OpenError::Delivery(io::ErrorKind::ConnectionAborted.into()))
            }
            Err(_) => {
                let _ = authority.revoke(target.session, RevokeReason::SharedHostUnavailable);
                Err(OpenError::Delivery(io::ErrorKind::ConnectionAborted.into()))
            }
        }
    }
}
