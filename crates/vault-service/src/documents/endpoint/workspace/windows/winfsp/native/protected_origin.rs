//! Request admission for a protected-folder mount.

use windows_sys::{
    Wdk::Storage::FileSystem::{FILE_DELETE_ON_CLOSE, FILE_NON_DIRECTORY_FILE, FILE_OPEN},
    Win32::{
        Foundation::{NTSTATUS, STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER},
        Storage::FileSystem::{
            DELETE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, READ_CONTROL,
            SYNCHRONIZE,
        },
    },
};

use crate::{
    coordinator::{Coordinator, FolderMetadataTarget},
    documents::endpoint::workspace::protected_folder_admission::{Blocked, ProgramAdmission},
    ipc::windows::{LaunchIdentity, NativeLogon},
};

use super::Request;

const LOOKUP: u32 = 0;
const OPEN: u32 = 1;
const RENAME: u32 = 6;
const SET_DELETE: u32 = 7;
const CLEANUP: u32 = 11;
const CLEANUP_UNLINK: u32 = 1;

const DIRECTORY_LIST_ACCESS: u32 =
    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OpenAccess {
    NamesOnly,
    Program { delete: bool },
}

pub(super) struct ProtectedOrigin {
    programs: ProgramAdmission,
    owner: NativeLogon,
    operator: LaunchIdentity,
}

impl ProtectedOrigin {
    pub(super) fn new(
        programs: ProgramAdmission,
        owner: NativeLogon,
        operator: LaunchIdentity,
    ) -> Self {
        Self {
            programs,
            owner,
            operator,
        }
    }

    pub(super) fn recently_blocked(&self) -> Option<Blocked> {
        self.programs.recently_blocked()
    }

    pub(super) fn open(
        &mut self,
        authority: &Coordinator,
        target: FolderMetadataTarget<'_>,
        request: &Request,
        arrival: u64,
        existing_directory: bool,
    ) -> Result<OpenAccess, NTSTATUS> {
        self.require_live(authority, target)?;
        self.open_in_sign_in(request, arrival, existing_directory)
    }

    pub(super) fn open_in_sign_in(
        &mut self,
        request: &Request,
        arrival: u64,
        existing_directory: bool,
    ) -> Result<OpenAccess, NTSTATUS> {
        let origin = request.origin(arrival)?;
        if !self
            .owner
            .matches_request_token(origin.effective_token)
            .unwrap_or(false)
        {
            return Err(STATUS_ACCESS_DENIED);
        }
        match request.operation {
            LOOKUP => return Ok(OpenAccess::NamesOnly),
            OPEN => {}
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        if names_only(request, existing_directory) {
            return Ok(OpenAccess::NamesOnly);
        }
        if !self.admit_program(request, arrival) {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(OpenAccess::Program {
            delete: request.access & DELETE != 0,
        })
    }

    /// Use the access retained by this open context after resolving the handle
    /// on this mount. An unlink cleanup can arrive after the caller exits.
    pub(super) fn mutation(
        &mut self,
        authority: &Coordinator,
        target: FolderMetadataTarget<'_>,
        request: &Request,
        arrival: u64,
        opened: OpenAccess,
    ) -> Result<(), NTSTATUS> {
        self.require_live(authority, target)?;
        self.mutation_in_sign_in(request, arrival, opened)
    }

    pub(super) fn mutation_in_sign_in(
        &mut self,
        request: &Request,
        arrival: u64,
        opened: OpenAccess,
    ) -> Result<(), NTSTATUS> {
        if !matches!(request.operation, RENAME | SET_DELETE)
            && (request.operation != CLEANUP || request.options != CLEANUP_UNLINK)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        ProgramAdmission::allows_handle_mutation(
            request.pid,
            request.handle != 0 && opened == OpenAccess::Program { delete: true },
            |_| self.admit_program(request, arrival),
        )
        .then_some(())
        .ok_or(STATUS_ACCESS_DENIED)
    }

    fn require_live(
        &self,
        authority: &Coordinator,
        target: FolderMetadataTarget<'_>,
    ) -> Result<(), NTSTATUS> {
        authority
            .deliver_folder_metadata(self.operator.execution(), target, || ())
            .map_err(|_| STATUS_ACCESS_DENIED)
    }

    pub(super) fn admit_program(&mut self, request: &Request, arrival: u64) -> bool {
        request.origin(arrival).is_ok_and(|origin| {
            self.programs.allows_windows_process(
                origin.pid,
                origin.request_arrival,
                origin.effective_token,
                &self.owner,
                Some(&self.operator),
            )
        })
    }
}

fn names_only(request: &Request, existing_directory: bool) -> bool {
    existing_directory
        && request.options >> 24 == FILE_OPEN
        && request.options & (FILE_DELETE_ON_CLOSE | FILE_NON_DIRECTORY_FILE) == 0
        && request.access & !DIRECTORY_LIST_ACCESS == 0
}

#[cfg(test)]
mod tests {
    use std::ptr::{null, null_mut};

    use super::*;

    #[test]
    fn name_listing_permission_cannot_open_file_data_or_grant_mutation_rights() {
        let mut request = Request {
            operation: OPEN,
            pid: 0,
            token: null_mut(),
            name: null(),
            handle: 0,
            offset: 0,
            access: DIRECTORY_LIST_ACCESS,
            share: 0,
            options: FILE_OPEN << 24,
            length: 0,
            buffer: null_mut(),
        };
        assert!(names_only(&request, true));
        assert!(!names_only(&request, false));
        request.access |= DELETE;
        assert!(!names_only(&request, true));
        request.access = DIRECTORY_LIST_ACCESS;
        request.options |= FILE_DELETE_ON_CLOSE;
        assert!(!names_only(&request, true));
        request.options = (FILE_OPEN + 1) << 24;
        assert!(!names_only(&request, true));
    }
}
