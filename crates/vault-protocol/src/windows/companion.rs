//! Bounded local transport for protected workspace leases and the installed folder browser.

use std::{
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::null_mut,
    sync::{Mutex, TryLockError},
    time::Instant,
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Storage::FileSystem::SECURITY_IDENTIFICATION, System::Pipes::PeekNamedPipe,
};

use crate::{ProfileId, ResourceId, VaultId};

use super::{
    Client, Error, InstalledService, discovery, installation, read_message, write_message,
};

pub const SERVICE_NAME: &str = "MexasafeCompanion";
pub const PIPE_NAME: &str = r"\\.\pipe\Mexasafe.CompanionLease";
const LOCAL_SYSTEM: &str = "S-1-5-18";
const OPEN: &[u8; 8] = b"MXCP\0\0\0\x02";
const SIGNED_IN_OPEN: &[u8; 8] = b"MXSI\0\0\0\x01";
pub const SIGNED_IN_READY: &[u8; 8] = b"MXSR\0\0\0\x01";
pub const DESKTOP_HELPER_OPEN: &[u8; 8] = b"MXDH\0\0\0\x01";
pub const DESKTOP_HELPER_READY: &[u8; 8] = b"MXDR\0\0\0\x01";
const DESKTOP_HELPER_LAUNCH: &[u8; 8] = b"MXDL\0\0\0\x01";
const TOKEN: &[u8; 8] = b"MXCT\0\0\0\x01";
const HOME_PROFILE_TOKEN: &[u8; 8] = b"MXCT\0\0\0\x02";
const JOB: &[u8; 8] = b"MXCJ\0\0\0\x01";
const PROMPT_JOB: &[u8; 8] = b"MXCA\0\0\0\x02";
const DESKTOP: &[u8; 8] = b"MXCD\0\0\0\x02";
const DESKTOP_READY: &[u8; 8] = b"MXCR\0\0\0\x01";
const CREATE_APPROVAL: &[u8; 8] = b"MXPA\0\0\0\x02";
const PROCESS_CREATED: &[u8; 8] = b"MXPC\0\0\0\x01";
const WORKSPACE_TARGET: &[u8; 8] = b"MXWT\0\0\0\x01";
const SIGNED_IN_WORKSPACE_TARGET: &[u8; 8] = b"MXST\0\0\0\x01";
const WORKSPACE_LAUNCH: &[u8; 8] = b"MXWL\0\0\0\x01";
const COM_READINESS: &[u8; 8] = b"MXCQ\0\0\0\x01";
const BROWSER_LAUNCH: &[u8; 8] = b"MXFB\0\0\0\x01";
pub const WORKSPACE_PREPARED: &[u8; 8] = b"MXWP\0\0\0\x01";
pub const DESKTOP_SHOW: &[u8; 8] = b"MXCS\0\0\0\x01";
pub const DESKTOP_SHOWN: &[u8; 8] = b"MXCV\0\0\0\x01";
pub const JOB_ACCEPTED: &[u8; 8] = b"MXCA\0\0\0\x01";
const WORKSPACE_SUCCESSOR: &[u8; 8] = b"MXHS\0\0\0\x01";
pub const SUCCESSOR_ACCEPTED: &[u8; 8] = b"MXHA\0\0\0\x01";
pub const SUCCESSOR_REQUEST_BYTES: usize = 16;
pub const MAX_REQUEST_BYTES: usize = 115;
pub const MAX_INITIAL_FRAME_BYTES: usize = 161;
pub const RESPONSE_BYTES: usize = 16;
pub const JOB_REQUEST_BYTES: usize = 24;
const MAX_WORKSPACE_TARGET_BYTES: usize = 8 + 32 + 3 * crate::broker::export::MAX_NAME_UNITS;
const SIGNED_IN_WORKSPACE_SCOPE_BYTES: usize = 5 * 16 + 1;
pub const MAX_LEASE_FRAME_BYTES: usize =
    MAX_WORKSPACE_TARGET_BYTES + SIGNED_IN_WORKSPACE_SCOPE_BYTES;
pub const MAX_DESKTOP_LAUNCH_BYTES: usize = 34 + MAX_INITIAL_FRAME_BYTES + MAX_LEASE_FRAME_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub struct OpenRequest<'a> {
    pub operator_sid: &'a str,
    pub session: u32,
    pub workspace: Option<WorkspaceReview>,
}

/// Opens a workspace lease for an existing operator logon. The runtime
/// resolves the operator token independently and never transfers it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedInWorkspaceOpen<'a> {
    pub operator_sid: &'a str,
    pub session: u32,
    pub logon_id: u64,
    pub review: WorkspaceReview,
}

impl<'a> SignedInWorkspaceOpen<'a> {
    fn valid(&self) -> bool {
        !matches!(self.session, 0 | u32::MAX)
            && self.logon_id != 0
            && self.review.valid()
            && valid_operator_sid(self.operator_sid)
    }

    fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut frame = Vec::with_capacity(MAX_INITIAL_FRAME_BYTES);
        frame.extend_from_slice(SIGNED_IN_OPEN);
        frame.extend_from_slice(&self.session.to_le_bytes());
        frame.extend_from_slice(&self.logon_id.to_le_bytes());
        frame.extend_from_slice(&self.review.profile.0);
        frame.extend_from_slice(&self.review.revision);
        frame.extend_from_slice(self.operator_sid.as_bytes());
        Some(frame)
    }

    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        if frame.len() > MAX_INITIAL_FRAME_BYTES {
            return None;
        }
        let (session, rest) = frame
            .strip_prefix(SIGNED_IN_OPEN)?
            .split_first_chunk::<4>()?;
        let (logon_id, rest) = rest.split_first_chunk::<8>()?;
        let (profile, rest) = rest.split_first_chunk::<16>()?;
        let (revision, operator_sid) = rest.split_first_chunk::<32>()?;
        let request = Self {
            operator_sid: std::str::from_utf8(operator_sid).ok()?,
            session: u32::from_le_bytes(*session),
            logon_id: u64::from_le_bytes(*logon_id),
            review: WorkspaceReview {
                profile: ProfileId(*profile),
                revision: *revision,
            },
        };
        request.valid().then_some(request)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceReview {
    pub profile: ProfileId,
    pub revision: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceTarget<'a> {
    pub slot: [u8; 32],
    pub leaf: &'a str,
}

pub fn workspace_slot_id(configured_root: &str) -> [u8; 32] {
    Sha256::digest(configured_root.as_bytes()).into()
}

impl WorkspaceTarget<'_> {
    fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut frame = Vec::with_capacity(40 + self.leaf.len());
        frame.extend_from_slice(WORKSPACE_TARGET);
        frame.extend_from_slice(&self.slot);
        frame.extend_from_slice(self.leaf.as_bytes());
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<WorkspaceTarget<'_>> {
        if frame.len() > MAX_WORKSPACE_TARGET_BYTES {
            return None;
        }
        Self::decode_fields(frame.strip_prefix(WORKSPACE_TARGET)?)
    }

    fn valid(&self) -> bool {
        self.slot != [0; 32] && crate::broker::export::valid_windows_file_name(self.leaf)
    }

    fn decode_fields(fields: &[u8]) -> Option<WorkspaceTarget<'_>> {
        let (slot, leaf) = fields.split_first_chunk::<32>()?;
        let target = WorkspaceTarget {
            slot: *slot,
            leaf: std::str::from_utf8(leaf).ok()?,
        };
        target.valid().then_some(target)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedInWorkspaceScope {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub collection: [u8; 16],
    pub generation: [u8; 16],
    pub directory: [u8; 16],
    pub edit: bool,
}

impl SignedInWorkspaceScope {
    pub fn folder_bytes(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        for (segment, value) in bytes.chunks_exact_mut(16).zip([
            self.vault.0,
            self.collection,
            self.generation,
            self.directory,
        ]) {
            segment.copy_from_slice(&value);
        }
        bytes
    }

    fn identifiers(self) -> [[u8; 16]; 5] {
        [
            self.vault.0,
            self.resource.0,
            self.collection,
            self.generation,
            self.directory,
        ]
    }

    fn valid(self) -> bool {
        !self.identifiers().contains(&[0; 16])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedInWorkspaceTarget<'a> {
    pub scope: SignedInWorkspaceScope,
    pub target: WorkspaceTarget<'a>,
}

impl SignedInWorkspaceTarget<'_> {
    fn encode(&self) -> Option<Vec<u8>> {
        if !self.scope.valid() || !self.target.valid() {
            return None;
        }
        let mut frame =
            Vec::with_capacity(40 + SIGNED_IN_WORKSPACE_SCOPE_BYTES + self.target.leaf.len());
        frame.extend_from_slice(SIGNED_IN_WORKSPACE_TARGET);
        for id in self.scope.identifiers() {
            frame.extend_from_slice(&id);
        }
        frame.push(u8::from(self.scope.edit));
        frame.extend_from_slice(&self.target.slot);
        frame.extend_from_slice(self.target.leaf.as_bytes());
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<SignedInWorkspaceTarget<'_>> {
        if frame.len() > MAX_LEASE_FRAME_BYTES {
            return None;
        }
        let (vault, rest) = frame
            .strip_prefix(SIGNED_IN_WORKSPACE_TARGET)?
            .split_first_chunk::<16>()?;
        let (resource, rest) = rest.split_first_chunk::<16>()?;
        let (collection, rest) = rest.split_first_chunk::<16>()?;
        let (generation, rest) = rest.split_first_chunk::<16>()?;
        let (directory, rest) = rest.split_first_chunk::<16>()?;
        let (edit, target) = rest.split_first()?;
        let scope = SignedInWorkspaceScope {
            vault: VaultId(*vault),
            resource: ResourceId(*resource),
            collection: *collection,
            generation: *generation,
            directory: *directory,
            edit: match edit {
                0 => false,
                1 => true,
                _ => return None,
            },
        };
        scope.valid().then_some(SignedInWorkspaceTarget {
            scope,
            target: WorkspaceTarget::decode_fields(target)?,
        })
    }
}

impl WorkspaceReview {
    fn valid(self) -> bool {
        self.profile.0 != [0; 16] && self.revision != [0; 32]
    }
}

impl OpenRequest<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.session == 0
            || !valid_operator_sid(self.operator_sid)
            || !self.workspace.is_none_or(WorkspaceReview::valid)
        {
            return Err(Error::InvalidAddress);
        }
        let mut frame = Vec::with_capacity(MAX_REQUEST_BYTES);
        frame.extend_from_slice(OPEN);
        frame.extend_from_slice(&self.session.to_le_bytes());
        frame.push(u8::from(self.workspace.is_some()));
        if let Some(workspace) = self.workspace {
            frame.extend_from_slice(&workspace.profile.0);
            frame.extend_from_slice(&workspace.revision);
        }
        frame.extend_from_slice(self.operator_sid.as_bytes());
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<OpenRequest<'_>> {
        if frame.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let frame = frame.strip_prefix(OPEN)?;
        let (session, frame) = frame.split_first_chunk::<4>()?;
        let session = u32::from_le_bytes(*session);
        let (kind, frame) = frame.split_first()?;
        let (workspace, sid) = match kind {
            0 => (None, frame),
            1 => {
                let (profile, frame) = frame.split_first_chunk::<16>()?;
                let (revision, sid) = frame.split_first_chunk::<32>()?;
                let review = WorkspaceReview {
                    profile: ProfileId(*profile),
                    revision: *revision,
                };
                if !review.valid() {
                    return None;
                }
                (Some(review), sid)
            }
            _ => return None,
        };
        let operator_sid = std::str::from_utf8(sid).ok()?;
        (session != 0 && valid_operator_sid(operator_sid)).then_some(OpenRequest {
            operator_sid,
            session,
            workspace,
        })
    }
}

pub fn valid_operator_sid(sid: &str) -> bool {
    let Some(suffix) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    valid_sid_parts(suffix, 4)
}

pub fn valid_package_sid(sid: &str) -> bool {
    let Some(suffix) = sid.strip_prefix("S-1-15-2-") else {
        return false;
    };
    valid_sid_parts(suffix, 7)
}

fn valid_sid_parts(suffix: &str, count: usize) -> bool {
    let mut parts = suffix.split('-');
    parts.clone().count() == count
        && parts.all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u32>().is_ok()
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopLabels<'a> {
    pub application: &'a str,
    pub folder: &'a str,
}

impl DesktopLabels<'_> {
    pub fn valid(self) -> bool {
        [self.application, self.folder].into_iter().all(|label| {
            !label.trim().is_empty()
                && label.len() <= 255
                && !label.chars().any(|character| {
                    character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
                })
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesktopAccess<'a> {
    Approval,
    Contained,
    SignedInContained,
    Strict(&'a str),
}

impl<'a> DesktopAccess<'a> {
    pub fn package(self) -> Option<&'a str> {
        match self {
            Self::Strict(package) => Some(package),
            Self::Approval | Self::Contained | Self::SignedInContained => None,
        }
    }

    pub fn marker(self) -> &'a str {
        match self {
            Self::Approval => "-",
            Self::Contained => "contained",
            Self::SignedInContained => "signed-in-contained",
            Self::Strict(package) => package,
        }
    }

    pub fn from_marker(marker: &'a str) -> Option<Self> {
        match marker {
            "-" => Some(Self::Approval),
            "contained" => Some(Self::Contained),
            "signed-in-contained" => Some(Self::SignedInContained),
            package if valid_package_sid(package) => Some(Self::Strict(package)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopRequest<'a> {
    pub access: DesktopAccess<'a>,
    pub labels: DesktopLabels<'a>,
}

impl DesktopRequest<'_> {
    fn encode(self) -> Option<Vec<u8>> {
        if !self.access.package().is_none_or(valid_package_sid) || !self.labels.valid() {
            return None;
        }
        let fields = [
            if self.access == DesktopAccess::Approval {
                ""
            } else {
                self.access.marker()
            },
            self.labels.application,
            self.labels.folder,
        ];
        let sizes = fields.map(|field| field.len() as u8);
        let mut frame = Vec::with_capacity(
            DESKTOP.len() + sizes.len() + fields.iter().map(|field| field.len()).sum::<usize>(),
        );
        frame.extend_from_slice(DESKTOP);
        frame.extend(sizes);
        frame.extend(fields.into_iter().flat_map(str::bytes));
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<DesktopRequest<'_>> {
        if frame.len() > MAX_LEASE_FRAME_BYTES {
            return None;
        }
        let (sizes, fields) = frame.strip_prefix(DESKTOP)?.split_first_chunk::<3>()?;
        let (package, fields) = fields.split_at_checked(usize::from(sizes[0]))?;
        let (application, folder) = fields.split_at_checked(usize::from(sizes[1]))?;
        let access = match std::str::from_utf8(package).ok()? {
            "" => DesktopAccess::Approval,
            "-" => return None,
            marker => DesktopAccess::from_marker(marker)?,
        };
        let labels = DesktopLabels {
            application: std::str::from_utf8(application).ok()?,
            folder: std::str::from_utf8(folder).ok()?,
        };
        (folder.len() == usize::from(sizes[2]) && labels.valid())
            .then_some(DesktopRequest { access, labels })
    }
}

pub fn encode_desktop_ready(ticket: [u8; 16]) -> [u8; 24] {
    let mut frame = [0; 24];
    frame[..8].copy_from_slice(DESKTOP_READY);
    frame[8..].copy_from_slice(&ticket);
    frame
}

pub fn protected_desktop_name(ticket: [u8; 16]) -> String {
    format!("Mexasafe-{:032x}", u128::from_be_bytes(ticket))
}

pub fn encode_token(handle: usize, unencrypted_profile: bool) -> Option<[u8; RESPONSE_BYTES]> {
    if !valid_handle(handle) {
        return None;
    }
    let mut frame = [0; RESPONSE_BYTES];
    frame[..8].copy_from_slice(if unencrypted_profile {
        HOME_PROFILE_TOKEN
    } else {
        TOKEN
    });
    frame[8..].copy_from_slice(&(handle as u64).to_le_bytes());
    Some(frame)
}

pub struct JobRequest {
    pub job: usize,
    pub process: usize,
    pub approval_only: bool,
}

impl JobRequest {
    fn encode(&self) -> Option<[u8; JOB_REQUEST_BYTES]> {
        if !valid_handle(self.job) || !valid_handle(self.process) {
            return None;
        }
        let mut frame = [0; JOB_REQUEST_BYTES];
        frame[..8].copy_from_slice(if self.approval_only { PROMPT_JOB } else { JOB });
        frame[8..16].copy_from_slice(&(self.job as u64).to_le_bytes());
        frame[16..].copy_from_slice(&(self.process as u64).to_le_bytes());
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (handles, approval_only) = if let Some(handles) = frame.strip_prefix(JOB) {
            (handles, false)
        } else {
            (frame.strip_prefix(PROMPT_JOB)?, true)
        };
        let (job, process) = handles.split_first_chunk::<8>()?;
        let job = usize::try_from(u64::from_le_bytes(*job)).ok()?;
        let process = usize::try_from(u64::from_le_bytes(process.try_into().ok()?)).ok()?;
        (valid_handle(job) && valid_handle(process)).then_some(Self {
            job,
            process,
            approval_only,
        })
    }
}

fn decode_token(frame: &[u8]) -> Option<(usize, bool)> {
    let unencrypted_profile = frame.starts_with(HOME_PROFILE_TOKEN);
    let raw: [u8; 8] = frame
        .strip_prefix(if unencrypted_profile {
            HOME_PROFILE_TOKEN
        } else {
            TOKEN
        })?
        .try_into()
        .ok()?;
    let value = usize::try_from(u64::from_le_bytes(raw)).ok()?;
    valid_handle(value).then_some((value, unencrypted_profile))
}

fn valid_handle(value: usize) -> bool {
    value != 0 && value < usize::MAX - 15
}

pub fn decode_successor_request(frame: &[u8]) -> Option<usize> {
    let handle = frame.strip_prefix(WORKSPACE_SUCCESSOR)?.try_into().ok()?;
    let handle = usize::try_from(u64::from_le_bytes(handle)).ok()?;
    valid_handle(handle).then_some(handle)
}

pub struct ApprovalLaunch {
    pub job: usize,
    pub directory: [u8; 16],
    pub workspace_desktop: Option<[u8; 16]>,
}

/// A one-shot request for the fixed release-bound folder browser. The runtime
/// independently resolves the operator token, installed profile and image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserLaunch<'a> {
    pub operator_sid: &'a str,
    pub session: u32,
    pub logon_id: u64,
    pub review: WorkspaceReview,
    pub job: usize,
    pub directory: [u8; 16],
    pub container: [u8; 16],
    pub explorer: bool,
}

impl<'a> BrowserLaunch<'a> {
    fn valid(self) -> bool {
        !matches!(self.session, 0 | u32::MAX)
            && self.logon_id != 0
            && valid_operator_sid(self.operator_sid)
            && self.review.valid()
            && valid_handle(self.job)
            && self.directory != [0; 16]
            && self.container != [0; 16]
    }

    fn encode(self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut frame = Vec::with_capacity(MAX_INITIAL_FRAME_BYTES);
        frame.extend_from_slice(BROWSER_LAUNCH);
        frame.extend_from_slice(&self.session.to_le_bytes());
        frame.extend_from_slice(&self.logon_id.to_le_bytes());
        frame.extend_from_slice(&self.review.profile.0);
        frame.extend_from_slice(&self.review.revision);
        frame.extend_from_slice(&(self.job as u64).to_le_bytes());
        frame.extend_from_slice(&self.directory);
        frame.extend_from_slice(&self.container);
        frame.push(u8::from(self.explorer));
        frame.extend_from_slice(self.operator_sid.as_bytes());
        Some(frame)
    }

    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        if frame.len() > MAX_INITIAL_FRAME_BYTES {
            return None;
        }
        let (session, rest) = frame
            .strip_prefix(BROWSER_LAUNCH)?
            .split_first_chunk::<4>()?;
        let (logon_id, rest) = rest.split_first_chunk::<8>()?;
        let (profile, rest) = rest.split_first_chunk::<16>()?;
        let (revision, rest) = rest.split_first_chunk::<32>()?;
        let (job, rest) = rest.split_first_chunk::<8>()?;
        let (directory, rest) = rest.split_first_chunk::<16>()?;
        let (container, rest) = rest.split_first_chunk::<16>()?;
        let (explorer, operator_sid) = rest.split_first()?;
        let request = Self {
            operator_sid: std::str::from_utf8(operator_sid).ok()?,
            session: u32::from_le_bytes(*session),
            logon_id: u64::from_le_bytes(*logon_id),
            review: WorkspaceReview {
                profile: ProfileId(*profile),
                revision: *revision,
            },
            job: usize::try_from(u64::from_le_bytes(*job)).ok()?,
            directory: *directory,
            container: *container,
            explorer: match explorer {
                0 => false,
                1 => true,
                _ => return None,
            },
        };
        request.valid().then_some(request)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct WorkspaceLaunch {
    pub job: usize,
    pub directory: [u8; 16],
    pub container: Option<[u8; 16]>,
    pub scope: [u8; 64],
    pub helper: Option<WorkspaceReview>,
}

impl WorkspaceLaunch {
    fn encode(&self) -> Option<[u8; 161]> {
        if !valid_handle(self.job) || !self.helper.is_none_or(WorkspaceReview::valid) {
            return None;
        }
        let mut frame = [0; 161];
        frame[..8].copy_from_slice(WORKSPACE_LAUNCH);
        frame[8..16].copy_from_slice(&(self.job as u64).to_le_bytes());
        frame[16..32].copy_from_slice(&self.directory);
        if let Some(nonce) = self.container {
            frame[32] = 1;
            frame[33..49].copy_from_slice(&nonce);
        }
        frame[49..113].copy_from_slice(&self.scope);
        if let Some(helper) = self.helper {
            frame[113..129].copy_from_slice(&helper.profile.0);
            frame[129..].copy_from_slice(&helper.revision);
        }
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (job, rest) = frame
            .strip_prefix(WORKSPACE_LAUNCH)?
            .split_first_chunk::<8>()?;
        let job = usize::try_from(u64::from_le_bytes(*job)).ok()?;
        let (directory, rest) = rest.split_first_chunk::<16>()?;
        let (kind, rest) = rest.split_first()?;
        let (nonce, scope) = rest.split_first_chunk::<16>()?;
        let container = match kind {
            0 if *nonce == [0; 16] => None,
            1 => Some(*nonce),
            _ => return None,
        };
        let (scope, helper) = scope.split_first_chunk::<64>()?;
        let (profile, revision) = helper.split_first_chunk::<16>()?;
        let revision = revision.try_into().ok()?;
        let helper = if *profile == [0; 16] && revision == [0; 32] {
            None
        } else {
            let helper = WorkspaceReview {
                profile: ProfileId(*profile),
                revision,
            };
            if !helper.valid() {
                return None;
            }
            Some(helper)
        };
        valid_handle(job).then_some(Self {
            job,
            directory: *directory,
            container,
            scope: *scope,
            helper,
        })
    }
}

/// Request a probe for a reviewed helper already created within this lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComReadinessRequest {
    pub helper: WorkspaceReview,
}

impl ComReadinessRequest {
    fn encode(self) -> Option<[u8; 56]> {
        if !self.helper.valid() {
            return None;
        }
        let mut frame = [0; 56];
        frame[..8].copy_from_slice(COM_READINESS);
        frame[8..24].copy_from_slice(&self.helper.profile.0);
        frame[24..].copy_from_slice(&self.helper.revision);
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (profile, revision) = frame
            .strip_prefix(COM_READINESS)?
            .split_first_chunk::<16>()?;
        let helper = WorkspaceReview {
            profile: ProfileId(*profile),
            revision: revision.try_into().ok()?,
        };
        helper.valid().then_some(Self { helper })
    }
}

impl ApprovalLaunch {
    fn encode(&self) -> Option<[u8; 48]> {
        if !valid_handle(self.job) || self.workspace_desktop == Some([0; 16]) {
            return None;
        }
        let mut frame = [0; 48];
        frame[..8].copy_from_slice(CREATE_APPROVAL);
        frame[8..16].copy_from_slice(&(self.job as u64).to_le_bytes());
        frame[16..32].copy_from_slice(&self.directory);
        if let Some(ticket) = self.workspace_desktop {
            frame[32..].copy_from_slice(&ticket);
        }
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (job, rest) = frame
            .strip_prefix(CREATE_APPROVAL)?
            .split_first_chunk::<8>()?;
        let job = usize::try_from(u64::from_le_bytes(*job)).ok()?;
        let (directory, ticket) = rest.split_first_chunk::<16>()?;
        let ticket: [u8; 16] = ticket.try_into().ok()?;
        valid_handle(job).then_some(Self {
            job,
            directory: *directory,
            workspace_desktop: (ticket != [0; 16]).then_some(ticket),
        })
    }
}

pub fn encode_created_process(process: usize, thread: usize) -> Option<[u8; 24]> {
    if !valid_handle(process) || !valid_handle(thread) || process == thread {
        return None;
    }
    let mut frame = [0; 24];
    frame[..8].copy_from_slice(PROCESS_CREATED);
    frame[8..16].copy_from_slice(&(process as u64).to_le_bytes());
    frame[16..].copy_from_slice(&(thread as u64).to_le_bytes());
    Some(frame)
}

fn decode_created_process(frame: &[u8]) -> Option<(usize, usize)> {
    let (process, thread) = frame
        .strip_prefix(PROCESS_CREATED)?
        .split_first_chunk::<8>()?;
    let process = usize::try_from(u64::from_le_bytes(*process)).ok()?;
    let thread = usize::try_from(u64::from_le_bytes(thread.try_into().ok()?)).ok()?;
    (valid_handle(process) && valid_handle(thread) && process != thread)
        .then_some((process, thread))
}

/// Independently pin the installed broker before authenticating the local
/// pipe client. This handle grants process query and synchronization only.
pub fn pin_broker(deadline: Instant) -> Result<(OwnedHandle, String), Error> {
    let (bytes, digest) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    let (process, _) = discovery::pin_release(
        &InstalledService {
            executable: Path::new(record.executable),
            owner_sid: record.owner_sid,
        },
        digest,
        deadline,
    )?;
    Ok((process, record.owner_sid.to_owned()))
}

pub fn installed_broker_owner() -> Result<String, Error> {
    let (bytes, _) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    Ok(record.owner_sid.to_owned())
}

pub fn desktop_helper_endpoint(ticket: [u8; 16]) -> Option<String> {
    (ticket != [0; 16]).then(|| {
        format!(
            r"\\.\pipe\Mexasafe.DesktopLaunch.{:032x}",
            u128::from_be_bytes(ticket)
        )
    })
}

pub struct DesktopHelperConnection {
    client: Client,
}

impl DesktopHelperConnection {
    /// The caller supplies the exact helper process handle returned by the
    /// trusted runtime launch. A named-pipe server cannot supply this handle.
    pub fn connect(
        ticket: [u8; 16],
        helper: OwnedHandle,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let name = desktop_helper_endpoint(ticket).ok_or(Error::InvalidAddress)?;
        let client =
            Client::connect_authenticated(&name, helper, SECURITY_IDENTIFICATION, deadline)?;
        let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
        write_message(pipe, DESKTOP_HELPER_OPEN, deadline)?;
        let mut reply = [0; RESPONSE_BYTES];
        let received = read_message(pipe, &mut reply, deadline)?;
        if &reply[..received] != DESKTOP_HELPER_READY {
            return Err(Error::UnexpectedServer);
        }
        client.verify_server(pipe)?;
        Ok(Self { client })
    }

    pub fn require_current(&self) -> Result<(), Error> {
        self.client
            .verify_server(self.client.pipe.as_ref().ok_or(Error::Closed)?)
    }

    pub fn create_workspace(
        &self,
        launch: DesktopHelperLaunch<'_>,
        deadline: Instant,
    ) -> Result<(OwnedHandle, OwnedHandle), Error> {
        let frame = zeroize::Zeroizing::new(launch.encode().ok_or(Error::InvalidAddress)?);
        request_process(&self.client, &frame, deadline)
    }

    pub fn create_approval(
        &self,
        launch: ApprovalLaunch,
        deadline: Instant,
    ) -> Result<(OwnedHandle, OwnedHandle), Error> {
        if launch.workspace_desktop.is_none() || launch.directory == [0; 16] {
            return Err(Error::InvalidAddress);
        }
        let frame = launch.encode().ok_or(Error::InvalidAddress)?;
        request_process(&self.client, &frame, deadline)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopHelperLaunch<'a> {
    /// A job handle in the authenticated runtime process.
    pub job: usize,
    pub directory: [u8; 16],
    pub operator: SignedInWorkspaceOpen<'a>,
    pub workspace: SignedInWorkspaceTarget<'a>,
}

impl DesktopHelperLaunch<'_> {
    fn encode(self) -> Option<Vec<u8>> {
        if !valid_handle(self.job) || self.directory == [0; 16] {
            return None;
        }
        let operator = self.operator.encode()?;
        let target = zeroize::Zeroizing::new(self.workspace.encode()?);
        let mut frame = Vec::with_capacity(34 + operator.len() + target.len());
        frame.extend_from_slice(DESKTOP_HELPER_LAUNCH);
        frame.extend_from_slice(&(self.job as u64).to_le_bytes());
        frame.extend_from_slice(&self.directory);
        frame.extend_from_slice(&u16::try_from(operator.len()).ok()?.to_le_bytes());
        frame.extend_from_slice(&operator);
        frame.extend_from_slice(&target);
        Some(frame)
    }

    pub fn decode(frame: &[u8]) -> Option<DesktopHelperLaunch<'_>> {
        if frame.len() > MAX_DESKTOP_LAUNCH_BYTES {
            return None;
        }
        let (job, rest) = frame
            .strip_prefix(DESKTOP_HELPER_LAUNCH)?
            .split_first_chunk::<8>()?;
        let (directory, rest) = rest.split_first_chunk::<16>()?;
        let (operator_len, rest) = rest.split_first_chunk::<2>()?;
        let (operator, target) =
            rest.split_at_checked(usize::from(u16::from_le_bytes(*operator_len)))?;
        let job = usize::try_from(u64::from_le_bytes(*job)).ok()?;
        if !valid_handle(job) || *directory == [0; 16] {
            return None;
        }
        Some(DesktopHelperLaunch {
            job,
            directory: *directory,
            operator: SignedInWorkspaceOpen::decode(operator)?,
            workspace: SignedInWorkspaceTarget::decode(target)?,
        })
    }
}

fn connect_runtime(deadline: Instant) -> Result<Client, Error> {
    let (bytes, digest) = installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    discovery::start_named(SERVICE_NAME, deadline)?;
    let (process, owner) = discovery::pin_named_release(
        SERVICE_NAME,
        &InstalledService {
            executable: Path::new(record.executable),
            owner_sid: LOCAL_SYSTEM,
        },
        digest,
        deadline,
    )?;
    let client =
        Client::connect_authenticated(PIPE_NAME, process, SECURITY_IDENTIFICATION, deadline)?;
    let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
    owner.check_pipe(pipe)?;
    client.verify_server(pipe)?;
    Ok(client)
}

/// Check whether the launch runtime is registered with the local service manager.
pub fn runtime_registered() -> Result<bool, Error> {
    discovery::service_registered(SERVICE_NAME)
}

/// Ask the authenticated runtime to create the first-party browser suspended.
/// The reply only transfers the exact process and thread handles.
pub fn create_browser(
    request: BrowserLaunch<'_>,
    deadline: Instant,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let request = request.encode().ok_or(Error::InvalidAddress)?;
    request_process(&connect_runtime(deadline)?, &request, deadline)
}

fn request_process(
    client: &Client,
    request: &[u8],
    deadline: Instant,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
    client.verify_server(pipe)?;
    write_message(pipe, request, deadline)?;
    let mut reply = [0; 24];
    let used = read_message(pipe, &mut reply, deadline)?;
    let (process, thread) =
        decode_created_process(&reply[..used]).ok_or(Error::UnexpectedServer)?;
    // SAFETY: the authenticated runtime duplicates two distinct, owned
    // handles into this exact broker process before sending the reply.
    let handles = unsafe {
        (
            OwnedHandle::from_raw_handle(process as _),
            OwnedHandle::from_raw_handle(thread as _),
        )
    };
    client.verify_server(pipe)?;
    Ok(handles)
}

/// Dropping the connection releases the profile lease. Retain it until
/// the application job and its token handles have closed.
pub struct LeaseConnection {
    client: Client,
    desktop_switch: Mutex<()>,
    unencrypted_profile: bool,
}

impl LeaseConnection {
    pub fn acquire(
        request: &OpenRequest<'_>,
        deadline: Instant,
    ) -> Result<(Self, OwnedHandle), Error> {
        let frame = request.encode()?;
        let client = connect_runtime(deadline)?;
        let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
        write_message(pipe, &frame, deadline)?;
        let mut reply = [0; RESPONSE_BYTES];
        let received = read_message(pipe, &mut reply, deadline)?;
        let (token, unencrypted_profile) =
            decode_token(&reply[..received]).ok_or(Error::UnexpectedServer)?;
        // SAFETY: only the authenticated SCM runtime can publish this
        // response, and it duplicates a fresh owned token into this process.
        let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
        client.verify_server(pipe)?;
        Ok((
            Self {
                client,
                desktop_switch: Mutex::new(()),
                unencrypted_profile,
            },
            token,
        ))
    }

    pub fn unencrypted_profile(&self) -> bool {
        self.unencrypted_profile
    }

    pub fn acquire_signed_in_workspace(
        request: &SignedInWorkspaceOpen<'_>,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let frame = request.encode().ok_or(Error::InvalidAddress)?;
        let client = connect_runtime(deadline)?;
        let pipe = client.pipe.as_ref().ok_or(Error::Closed)?;
        write_message(pipe, &frame, deadline)?;
        let mut reply = [0; RESPONSE_BYTES];
        let received = read_message(pipe, &mut reply, deadline)?;
        if &reply[..received] != SIGNED_IN_READY {
            return Err(Error::UnexpectedServer);
        }
        client.verify_server(pipe)?;
        Ok(Self {
            client,
            desktop_switch: Mutex::new(()),
            unencrypted_profile: false,
        })
    }

    pub fn prepare_workspace(
        &self,
        request: WorkspaceTarget<'_>,
        deadline: Instant,
    ) -> Result<(), Error> {
        self.prepare_workspace_frame(request.encode().ok_or(Error::InvalidAddress)?, deadline)
    }

    pub fn prepare_signed_in_workspace(
        &self,
        request: SignedInWorkspaceTarget<'_>,
        deadline: Instant,
    ) -> Result<(), Error> {
        self.prepare_workspace_frame(request.encode().ok_or(Error::InvalidAddress)?, deadline)
    }

    fn prepare_workspace_frame(&self, request: Vec<u8>, deadline: Instant) -> Result<(), Error> {
        let request = zeroize::Zeroizing::new(request);
        let pipe = self.client.pipe.as_ref().ok_or(Error::Closed)?;
        self.client.verify_server(pipe)?;
        write_message(pipe, &request, deadline)?;
        let mut reply = [0; WORKSPACE_PREPARED.len()];
        let used = read_message(pipe, &mut reply, deadline)?;
        if &reply[..used] != WORKSPACE_PREPARED {
            return Err(Error::UnexpectedServer);
        }
        self.client.verify_server(pipe)
    }

    pub fn create_approval(
        &self,
        job: BorrowedHandle<'_>,
        directory: [u8; 16],
        workspace_desktop: Option<[u8; 16]>,
        deadline: Instant,
    ) -> Result<(OwnedHandle, OwnedHandle), Error> {
        let _exchange = self.desktop_switch.lock().map_err(|_| Error::Closed)?;
        let request = ApprovalLaunch {
            job: job.as_raw_handle() as usize,
            directory,
            workspace_desktop,
        }
        .encode()
        .ok_or(Error::InvalidAddress)?;
        request_process(&self.client, &request, deadline)
    }

    pub fn create_com_readiness_probe(
        &self,
        request: ComReadinessRequest,
        deadline: Instant,
    ) -> Result<(OwnedHandle, OwnedHandle), Error> {
        let _exchange = self.desktop_switch.lock().map_err(|_| Error::Closed)?;
        let request = request.encode().ok_or(Error::InvalidAddress)?;
        request_process(&self.client, &request, deadline)
    }

    pub fn create_workspace(
        &self,
        request: WorkspaceLaunch,
        deadline: Instant,
    ) -> Result<(OwnedHandle, OwnedHandle), Error> {
        let request = request.encode().ok_or(Error::InvalidAddress)?;
        request_process(&self.client, &request, deadline)
    }

    pub fn prepare_desktop(
        &self,
        request: DesktopRequest<'_>,
        deadline: Instant,
    ) -> Result<[u8; 16], Error> {
        let request = zeroize::Zeroizing::new(request.encode().ok_or(Error::InvalidAddress)?);
        let pipe = self.client.pipe.as_ref().ok_or(Error::Closed)?;
        self.client.verify_server(pipe)?;
        write_message(pipe, &request, deadline)?;
        let mut reply = [0; 24];
        let used = read_message(pipe, &mut reply, deadline)?;
        let ticket: [u8; 16] = reply[..used]
            .strip_prefix(DESKTOP_READY)
            .and_then(|ticket| ticket.try_into().ok())
            .ok_or(Error::UnexpectedServer)?;
        if ticket == [0; 16] {
            return Err(Error::UnexpectedServer);
        }
        self.client.verify_server(pipe)?;
        Ok(ticket)
    }

    pub fn show_desktop(&self, deadline: Instant) -> Result<(), Error> {
        let _switch = self.desktop_switch.lock().map_err(|_| Error::Closed)?;
        let pipe = self.client.pipe.as_ref().ok_or(Error::Closed)?;
        self.client.verify_server(pipe)?;
        write_message(pipe, DESKTOP_SHOW, deadline)?;
        let mut reply = [0; DESKTOP_SHOWN.len()];
        let used = read_message(pipe, &mut reply, deadline)?;
        if &reply[..used] != DESKTOP_SHOWN {
            return Err(Error::UnexpectedServer);
        }
        self.client.verify_server(pipe)
    }

    /// Register the broker's suspended root process and its private job.
    /// The runtime verifies both handles before acknowledging enrollment.
    pub fn attach_job(
        &self,
        job: BorrowedHandle<'_>,
        process: BorrowedHandle<'_>,
        approval_only: bool,
        deadline: Instant,
    ) -> Result<(), Error> {
        let pipe = self.client.pipe.as_ref().ok_or(Error::Closed)?;
        self.client.verify_server(pipe)?;
        let request = JobRequest {
            job: job.as_raw_handle() as usize,
            process: process.as_raw_handle() as usize,
            approval_only,
        }
        .encode()
        .ok_or(Error::InvalidAddress)?;
        write_message(pipe, &request, deadline)?;
        let mut response = [0; JOB_ACCEPTED.len()];
        let used = read_message(pipe, &mut response, deadline)?;
        if &response[..used] != JOB_ACCEPTED {
            return Err(Error::UnexpectedServer);
        }
        self.client.verify_server(pipe)
    }

    pub fn runtime_running(&self) -> bool {
        let switch = match self.desktop_switch.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(_)) => return false,
        };
        let Some(pipe) = &self.client.pipe else {
            return false;
        };
        if self.client.verify_server(pipe).is_err() {
            return false;
        }
        let mut pending = 0;
        // SAFETY: the owned client pipe and writable count are live. The
        // probe checks for closure without consuming a message.
        let live = unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut pending,
                null_mut(),
            )
        };
        live != 0 && (switch.is_none() || pending == 0)
    }

    /// Confirm the exact retained broker process in the original workspace lease.
    pub fn confirm_successor(
        &self,
        process: BorrowedHandle<'_>,
        deadline: Instant,
    ) -> Result<(), Error> {
        let _switch = self.desktop_switch.lock().map_err(|_| Error::Closed)?;
        let pipe = self.client.pipe.as_ref().ok_or(Error::Closed)?;
        self.client.verify_server(pipe)?;
        let handle = process.as_raw_handle() as usize;
        if !valid_handle(handle) {
            return Err(Error::InvalidAddress);
        }
        let mut request = [0; SUCCESSOR_REQUEST_BYTES];
        request[..8].copy_from_slice(WORKSPACE_SUCCESSOR);
        request[8..].copy_from_slice(&(handle as u64).to_le_bytes());
        write_message(pipe, &request, deadline)?;
        let mut response = [0; SUCCESSOR_ACCEPTED.len()];
        let used = read_message(pipe, &mut response, deadline)?;
        if &response[..used] != SUCCESSOR_ACCEPTED {
            return Err(Error::UnexpectedServer);
        }
        self.client.verify_server(pipe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_request_requires_the_exact_version_and_a_real_handle() {
        let mut request = [0; SUCCESSOR_REQUEST_BYTES];
        request[..8].copy_from_slice(WORKSPACE_SUCCESSOR);
        assert_eq!(decode_successor_request(&request), None);
        request[8..].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(decode_successor_request(&request), None);
        request[8..].copy_from_slice(&32u64.to_le_bytes());
        assert_eq!(decode_successor_request(&request), Some(32));
        assert_eq!(decode_successor_request(&request[..15]), None);
        request[7] += 1;
        assert_eq!(decode_successor_request(&request), None);
    }

    #[test]
    fn desktop_request_binds_an_exact_package_and_an_opaque_ticket() {
        let package = "S-1-15-2-4294967295-2-3-4-5-6-7";
        let labels = DesktopLabels {
            application: "Office Editor",
            folder: "Protected\u{a0}資料",
        };
        let approval = DesktopRequest {
            access: DesktopAccess::Approval,
            labels,
        };
        assert_eq!(
            DesktopRequest::decode(&approval.encode().unwrap()),
            Some(approval)
        );
        let contained = DesktopRequest {
            access: DesktopAccess::Contained,
            labels,
        };
        assert_eq!(
            DesktopRequest::decode(&contained.encode().unwrap()),
            Some(contained)
        );
        let signed_in = DesktopRequest {
            access: DesktopAccess::SignedInContained,
            labels,
        };
        let signed_in_frame = signed_in.encode().unwrap();
        assert_eq!(DesktopRequest::decode(&signed_in_frame), Some(signed_in));
        assert_ne!(signed_in_frame, contained.encode().unwrap());
        assert_eq!(signed_in.access.package(), None);
        let request = DesktopRequest {
            access: DesktopAccess::Strict(package),
            labels,
        };
        let mut frame = request.encode().unwrap();
        assert_eq!(DesktopRequest::decode(&frame), Some(request));
        frame.push(0);
        assert!(DesktopRequest::decode(&frame).is_none());
        for folder in [" ", "line\nbreak", "line\u{2028}break"] {
            assert!(
                DesktopRequest {
                    labels: DesktopLabels { folder, ..labels },
                    ..request
                }
                .encode()
                .is_none()
            );
        }
        assert!(!valid_package_sid("S-1-15-2-1"));
        assert!(!valid_package_sid("S-1-15-2-01-2-3-4-5-6-7"));
        let ready = encode_desktop_ready([7; 16]);
        assert_eq!(&ready[..8], DESKTOP_READY);
        assert_eq!(&ready[8..], &[7; 16]);
    }

    #[test]
    fn opens_only_one_versioned_request_with_a_canonical_sid_and_session() {
        let request = OpenRequest {
            operator_sid: "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
            session: 17,
            workspace: None,
        };
        let frame = request.encode().unwrap();
        assert_eq!(OpenRequest::decode(&frame), Some(request));
        let mut bad = frame.clone();
        bad[7] = 1;
        assert!(OpenRequest::decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[8..12].fill(0);
        assert!(OpenRequest::decode(&bad).is_none());
        let mut bad = frame.clone();
        bad.push(0);
        assert!(OpenRequest::decode(&bad).is_none());
        assert!(OpenRequest::decode(&frame[..12]).is_none());
        assert!(!valid_operator_sid("S-1-5-18"));
        assert!(!valid_operator_sid("S-1-5-21-01-2-3-1000"));
    }

    #[test]
    fn workspace_lease_requires_a_profile_and_exact_review_revision() {
        let request = OpenRequest {
            operator_sid: "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
            session: 17,
            workspace: Some(WorkspaceReview {
                profile: ProfileId([17; 16]),
                revision: [31; 32],
            }),
        };
        let frame = request.encode().unwrap();
        assert_eq!(OpenRequest::decode(&frame), Some(request));
        for field in [13..29, 29..61] {
            let mut invalid = frame.clone();
            invalid[field].fill(0);
            assert!(OpenRequest::decode(&invalid).is_none());
        }
        for kind in [0, 2] {
            let mut invalid = frame.clone();
            invalid[12] = kind;
            assert!(OpenRequest::decode(&invalid).is_none());
        }
        assert!(OpenRequest::decode(&frame[..60]).is_none());
    }

    #[test]
    fn desktop_helper_endpoint_is_bound_to_a_distinct_nonzero_ticket() {
        assert!(desktop_helper_endpoint([0; 16]).is_none());
        assert_eq!(
            desktop_helper_endpoint([0x42; 16]).as_deref(),
            Some(r"\\.\pipe\Mexasafe.DesktopLaunch.42424242424242424242424242424242")
        );
        assert_ne!(
            desktop_helper_endpoint([1; 16]),
            desktop_helper_endpoint([2; 16])
        );
        assert!(decode_created_process(DESKTOP_HELPER_READY).is_none());
    }

    #[test]
    fn signed_in_workspace_lease_requires_an_exact_logon_and_review() {
        let request = SignedInWorkspaceOpen {
            operator_sid: "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
            session: 17,
            logon_id: 0x1234_5678_9abc_def0,
            review: WorkspaceReview {
                profile: ProfileId([17; 16]),
                revision: [31; 32],
            },
        };
        let frame = request.encode().unwrap();
        assert_eq!(SignedInWorkspaceOpen::decode(&frame), Some(request));
        assert!(OpenRequest::decode(&frame).is_none());
        assert!(BrowserLaunch::decode(&frame).is_none());
        assert!(WorkspaceLaunch::decode(&frame).is_none());
        assert!(decode_token(SIGNED_IN_READY).is_none());
        assert!(decode_created_process(SIGNED_IN_READY).is_none());

        for field in [8..12, 12..20, 20..36, 36..68] {
            let mut invalid = frame.clone();
            invalid[field].fill(0);
            assert!(SignedInWorkspaceOpen::decode(&invalid).is_none());
        }
        for (offset, value) in [(7, 2), (68, b'X')] {
            let mut invalid = frame.clone();
            invalid[offset] = value;
            assert!(SignedInWorkspaceOpen::decode(&invalid).is_none());
        }
        assert!(SignedInWorkspaceOpen::decode(&frame[..68]).is_none());
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(SignedInWorkspaceOpen::decode(&trailing).is_none());
        assert!(
            SignedInWorkspaceOpen {
                session: u32::MAX,
                ..request
            }
            .encode()
            .is_none()
        );
    }

    #[test]
    fn browser_launch_is_a_distinct_bounded_request_for_a_single_logon_and_review() {
        let request = BrowserLaunch {
            operator_sid: "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
            session: 17,
            logon_id: 0x1234_5678_9abc_def0,
            review: WorkspaceReview {
                profile: ProfileId([17; 16]),
                revision: [31; 32],
            },
            job: 16,
            directory: [42; 16],
            container: [43; 16],
            explorer: false,
        };
        for explorer in [false, true] {
            let request = BrowserLaunch {
                explorer,
                ..request
            };
            let frame = request.encode().unwrap();
            assert_eq!(frame.len(), MAX_INITIAL_FRAME_BYTES);
            assert_eq!(BrowserLaunch::decode(&frame), Some(request));
            assert!(OpenRequest::decode(&frame).is_none());
            assert!(WorkspaceLaunch::decode(&frame).is_none());
        }
        let frame = request.encode().unwrap();
        for field in [8..12, 12..20, 20..36, 36..68, 68..76, 76..92, 92..108] {
            let mut invalid = frame.clone();
            invalid[field].fill(0);
            assert!(BrowserLaunch::decode(&invalid).is_none());
        }
        for (offset, value) in [(7, 2), (108, 2), (109, b'X')] {
            let mut invalid = frame.clone();
            invalid[offset] = value;
            assert!(BrowserLaunch::decode(&invalid).is_none());
        }
        let mut invalid = frame.clone();
        invalid.extend_from_slice(&[0]);
        assert!(BrowserLaunch::decode(&invalid).is_none());
        assert!(BrowserLaunch::decode(&frame[..108]).is_none());
        assert!(
            BrowserLaunch {
                job: usize::MAX,
                ..request
            }
            .encode()
            .is_none()
        );
    }

    #[test]
    fn token_frames_reject_null_and_pseudo_handles() {
        assert!(encode_token(0, false).is_none());
        assert!(encode_token(usize::MAX, false).is_none());
        let response = encode_token(16, false).unwrap();
        assert_eq!(decode_token(&response), Some((16, false)));
        assert_eq!(decode_token(&response[1..]), None);
    }

    #[test]
    fn signed_in_workspace_target_binds_the_resource_and_requested_access() {
        let leaf = "界".repeat(crate::broker::export::MAX_NAME_UNITS);
        let request = SignedInWorkspaceTarget {
            scope: SignedInWorkspaceScope {
                vault: VaultId([1; 16]),
                resource: ResourceId([2; 16]),
                collection: [3; 16],
                generation: [4; 16],
                directory: [5; 16],
                edit: true,
            },
            target: WorkspaceTarget {
                slot: workspace_slot_id(r"C:\Protected\Slot"),
                leaf: &leaf,
            },
        };
        let frame = request.encode().unwrap();
        assert_eq!(frame.len(), MAX_LEASE_FRAME_BYTES);
        assert_eq!(SignedInWorkspaceTarget::decode(&frame), Some(request));
        assert!(WorkspaceTarget::decode(&frame).is_none());
        assert!(SignedInWorkspaceTarget::decode(&request.target.encode().unwrap()).is_none());
        for offset in (8..88).step_by(16) {
            let mut invalid = frame.clone();
            invalid[offset..offset + 16].fill(0);
            assert!(SignedInWorkspaceTarget::decode(&invalid).is_none());
        }
        let mut invalid = frame.clone();
        invalid[88] = 2;
        assert!(SignedInWorkspaceTarget::decode(&invalid).is_none());
        let mut invalid = frame;
        invalid.push(b'x');
        assert!(SignedInWorkspaceTarget::decode(&invalid).is_none());

        let launch = DesktopHelperLaunch {
            job: 32,
            directory: [6; 16],
            operator: SignedInWorkspaceOpen {
                operator_sid: "S-1-5-21-8-9-10-1001",
                session: 7,
                logon_id: 8,
                review: WorkspaceReview {
                    profile: ProfileId([9; 16]),
                    revision: [10; 32],
                },
            },
            workspace: request,
        };
        let frame = launch.encode().unwrap();
        assert_eq!(DesktopHelperLaunch::decode(&frame), Some(launch));
        assert!(WorkspaceLaunch::decode(&frame).is_none());
        assert!(DesktopHelperLaunch::decode(&frame[..34]).is_none());
        let mut invalid = frame;
        invalid[16..32].fill(0);
        assert!(DesktopHelperLaunch::decode(&invalid).is_none());
        assert!(
            DesktopHelperLaunch {
                job: usize::MAX,
                ..launch
            }
            .encode()
            .is_none()
        );
    }

    #[test]
    fn workspace_target_accepts_only_a_slot_id_and_a_file_leaf() {
        let slot = workspace_slot_id(r"C:\Protected\Slot");
        let leaf = "界".repeat(crate::broker::export::MAX_NAME_UNITS);
        let request = WorkspaceTarget { slot, leaf: &leaf };
        let frame = request.encode().unwrap();
        assert_eq!(frame.len(), MAX_WORKSPACE_TARGET_BYTES);
        let decoded = WorkspaceTarget::decode(&frame).unwrap();
        assert_eq!(decoded.slot, slot);
        assert_eq!(decoded.leaf, leaf);
        for invalid in [r"..\x.docx", r"C:\x.docx", "NUL.txt", "x.docx:stream"] {
            assert!(
                WorkspaceTarget {
                    slot,
                    leaf: invalid
                }
                .encode()
                .is_none()
            );
            let mut forged = frame[..40].to_vec();
            forged.extend_from_slice(invalid.as_bytes());
            assert!(WorkspaceTarget::decode(&forged).is_none());
        }
        let mut invalid = frame;
        invalid.push(b'x');
        assert!(WorkspaceTarget::decode(&invalid).is_none());
        invalid[8..40].fill(0);
        assert!(WorkspaceTarget::decode(&invalid[..40 + leaf.len()]).is_none());
    }

    #[test]
    fn approval_launch_frames_bind_the_job_and_directory_and_return_distinct_handles() {
        let request = ApprovalLaunch {
            job: 16,
            directory: [23; 16],
            workspace_desktop: None,
        };
        let frame = request.encode().unwrap();
        let decoded = ApprovalLaunch::decode(&frame).unwrap();
        assert_eq!(decoded.job, request.job);
        assert_eq!(decoded.directory, request.directory);
        assert_eq!(decoded.workspace_desktop, None);
        for invalid in [0, usize::MAX] {
            assert!(
                ApprovalLaunch {
                    job: invalid,
                    directory: request.directory,
                    workspace_desktop: None,
                }
                .encode()
                .is_none()
            );
            assert!(encode_created_process(invalid, 32).is_none());
        }
        assert!(ApprovalLaunch::decode(&frame[..31]).is_none());
        assert!(encode_created_process(32, 32).is_none());
        let reply = encode_created_process(32, 48).unwrap();
        assert_eq!(decode_created_process(&reply), Some((32, 48)));
        assert_eq!(decode_created_process(&reply[..23]), None);
    }

    #[test]
    fn in_session_approval_frame_binds_opaque_workspace_desktop() {
        let mut request = ApprovalLaunch {
            job: 16,
            directory: [23; 16],
            workspace_desktop: Some([42; 16]),
        };
        let frame = request.encode().unwrap();
        assert_eq!(
            ApprovalLaunch::decode(&frame).unwrap().workspace_desktop,
            request.workspace_desktop
        );
        assert!(ApprovalLaunch::decode(&frame[..32]).is_none());
        request.workspace_desktop = Some([0; 16]);
        assert!(request.encode().is_none());
    }

    #[test]
    fn workspace_launch_preserves_the_job_scope_and_optional_helper_revision() {
        let mut launch = WorkspaceLaunch {
            job: 16,
            directory: [23; 16],
            container: Some([7; 16]),
            scope: [31; 64],
            helper: None,
        };
        let root = launch.encode().unwrap();
        assert!(WorkspaceLaunch::decode(&root) == Some(launch));
        launch.helper = Some(WorkspaceReview {
            profile: ProfileId([2; 16]),
            revision: [3; 32],
        });
        let helper = launch.encode().unwrap();
        assert!(WorkspaceLaunch::decode(&helper) == Some(launch));
        assert!(WorkspaceLaunch::decode(&helper[..113]).is_none());
        let mut invalid = helper;
        invalid[129..].fill(0);
        assert!(WorkspaceLaunch::decode(&invalid).is_none());
        let mut invalid = helper;
        invalid[32] = 0;
        assert!(WorkspaceLaunch::decode(&invalid).is_none());
        let mut invalid = helper;
        invalid[8..16].fill(0xff);
        assert!(WorkspaceLaunch::decode(&invalid).is_none());
    }

    #[test]
    fn com_readiness_frame_accepts_only_an_exact_helper_review() {
        let request = ComReadinessRequest {
            helper: WorkspaceReview {
                profile: ProfileId([3; 16]),
                revision: [8; 32],
            },
        };
        let frame = request.encode().unwrap();
        assert_eq!(ComReadinessRequest::decode(&frame), Some(request));
        assert!(WorkspaceLaunch::decode(&frame).is_none());
        assert!(ComReadinessRequest::decode(&frame[..55]).is_none());
        let mut extended = frame.to_vec();
        extended.push(0);
        assert!(ComReadinessRequest::decode(&extended).is_none());
        let mut invalid = frame;
        invalid[24..].fill(0);
        assert!(ComReadinessRequest::decode(&invalid).is_none());
        let mut invalid = frame;
        invalid[8..24].fill(0);
        assert!(ComReadinessRequest::decode(&invalid).is_none());
    }

    #[test]
    fn job_frames_require_two_real_handle_values() {
        let frame = JobRequest {
            job: 16,
            process: 32,
            approval_only: false,
        }
        .encode()
        .unwrap();
        let decoded = JobRequest::decode(&frame).unwrap();
        assert_eq!((decoded.job, decoded.process), (16, 32));
        assert!(!decoded.approval_only);
        let approval = JobRequest {
            approval_only: true,
            ..decoded
        }
        .encode()
        .unwrap();
        assert!(JobRequest::decode(&approval).unwrap().approval_only);
        assert!(JobRequest::decode(&frame[..23]).is_none());
        let mut pseudo_process = frame;
        pseudo_process[16..].fill(0xff);
        assert!(JobRequest::decode(&pseudo_process).is_none());
        assert!(
            JobRequest {
                job: 0,
                process: 32,
                approval_only: false,
            }
            .encode()
            .is_none()
        );
    }
}
