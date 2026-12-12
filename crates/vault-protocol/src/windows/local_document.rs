//! Version-bound open, save, and handoff for Windows app adapters.

use std::{
    io::{self, Read, Seek},
    time::Instant,
};

use zeroize::Zeroizing;

use crate::{
    RequestId, SessionId, VersionId,
    broker::Mode,
    document::{
        Failure, Handoff,
        edit_buffer::EditBuffer,
        edit_workspace::EditWorkspace,
        reader,
        transfer::{self, Transfer},
    },
};

use super::{Client, DocumentReadHandle, Error};

#[derive(Debug)]
pub enum OpenError {
    Entropy(getrandom::Error),
    Transport(Error),
    Refused(reader::Failure),
}

/// Owns the accepted base version while the adapter uses the bound connection.
/// Read, write-back and handoff still require the service's live authorization.
pub struct LocalDocument<'a> {
    client: &'a mut Client,
    session: SessionId,
    version: Option<VersionId>,
    editable: bool,
    name: Zeroizing<String>,
}

impl<'a> LocalDocument<'a> {
    /// The returned stream is read-only. Its authenticated name is display data.
    pub fn open(
        client: &'a mut Client,
        session: SessionId,
        limit: u32,
        deadline: Instant,
    ) -> Result<(Self, DocumentReadHandle), OpenError> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(OpenError::Entropy)?;
        let opened = client
            .open_document_handle(
                reader::Request {
                    id: RequestId(id),
                    session,
                    limit,
                    report_access: true,
                },
                deadline,
            )
            .map_err(OpenError::Transport)?
            .map_err(OpenError::Refused)?;
        Ok((
            Self {
                client,
                session,
                version: Some(opened.version),
                editable: opened.access == Some(Mode::Edit),
                name: opened.name.clone(),
            },
            opened,
        ))
    }

    pub fn version(&self) -> Option<VersionId> {
        self.version
    }

    /// Whether the original approval offered write-back and the adapter
    /// still has a confirmed base. The service rechecks every save.
    pub fn can_save(&self) -> bool {
        self.editable && self.version.is_some()
    }

    /// Pass the version the app edited, the exact length, and the completed
    /// output stream. The callback can stop the upload before publication.
    pub fn save(
        &mut self,
        expected: VersionId,
        length: u32,
        output: impl Read,
        deadline: impl Fn() -> Instant,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<VersionId, transfer::Error<Error>> {
        self.require_version(expected)?;
        if !self.editable {
            return Err(transfer::Error::Refused(Failure::AccessDenied));
        }
        let result = Transfer::new(self.client, self.session, deadline)
            .save(expected, length, output, check);
        match result {
            Ok(saved) => self.version = Some(saved),
            Err(
                transfer::Error::CommitUnconfirmed(_)
                | transfer::Error::Transport(_)
                | transfer::Error::Refused(Failure::StaleVersion),
            ) => self.version = None,
            Err(transfer::Error::Refused(Failure::AccessDenied)) => self.editable = false,
            Err(_) => {}
        }
        result
    }

    /// Upload the complete buffer, independent of the app's seek position.
    pub fn save_buffer(
        &mut self,
        expected: VersionId,
        output: &EditBuffer,
        deadline: impl Fn() -> Instant,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<VersionId, transfer::Error<Error>> {
        // Each save is a bounded wire transfer; larger outputs are refused.
        let length =
            u32::try_from(output.len()).map_err(|_| transfer::Error::Refused(Failure::TooLarge))?;
        self.save(expected, length, output.reader(), deadline, check)
    }

    /// Start scratch work for this session's authenticated filename.
    pub fn replacement_workspace(&self, budget: u64) -> io::Result<EditWorkspace> {
        let version = self
            .version
            .filter(|_| self.editable)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        EditWorkspace::new(self.session, version, &self.name, budget)
    }

    /// Seed a workspace from the read handle delivered for this edit session.
    /// The returned primary is private and can be edited or replaced.
    pub fn working_copy(
        &self,
        mut source: DocumentReadHandle,
        capacity: u64,
        budget: u64,
    ) -> io::Result<EditWorkspace> {
        if source.session != self.session || self.version != Some(source.version) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if source.access != Some(Mode::Edit) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut workspace = self.replacement_workspace(budget)?;
        source.file.rewind()?;
        workspace.stage_primary(u64::from(source.length), capacity, source.file)?;
        Ok(workspace)
    }

    /// Save the promoted output. A confirmed commit advances its base and
    /// releases the output. Retryable errors keep the pending bytes.
    pub fn save_replacement(
        &mut self,
        workspace: &mut EditWorkspace,
        deadline: impl Fn() -> Instant,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<VersionId, transfer::Error<Error>> {
        self.save_workspace(workspace, deadline, check, false)
    }

    /// Save the primary and keep it available for another in-place edit.
    /// Only a confirmed commit advances its base version.
    pub fn save_working_copy(
        &mut self,
        workspace: &mut EditWorkspace,
        deadline: impl Fn() -> Instant,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<VersionId, transfer::Error<Error>> {
        self.save_workspace(workspace, deadline, check, true)
    }

    fn save_workspace(
        &mut self,
        workspace: &mut EditWorkspace,
        deadline: impl Fn() -> Instant,
        check: impl FnMut() -> io::Result<()>,
        retain_primary: bool,
    ) -> Result<VersionId, transfer::Error<Error>> {
        let (session, base) = workspace.binding();
        if self.session != session {
            return Err(transfer::Error::Refused(Failure::AccessDenied));
        }
        let output = workspace
            .replacement()
            .ok_or_else(|| transfer::Error::Local(io::ErrorKind::NotFound.into()))?;
        let version = self.save_buffer(base, output, deadline, check)?;
        workspace.committed(version, retain_primary);
        Ok(version)
    }

    /// A confirmed handoff only acknowledges intake. The recipient needs
    /// separate service authorization and hardware-key approval.
    pub fn handoff(
        &mut self,
        request: Handoff,
        deadline: Instant,
    ) -> Result<(), transfer::Error<Error>> {
        self.require_version(request.version)?;
        Transfer::new(self.client, self.session, || deadline).handoff(request)
    }

    fn require_version(&self, version: VersionId) -> Result<(), transfer::Error<Error>> {
        if self.version != Some(version) {
            return Err(transfer::Error::Refused(Failure::StaleVersion));
        }
        Ok(())
    }
}
