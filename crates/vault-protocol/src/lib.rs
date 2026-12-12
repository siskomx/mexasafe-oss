//! Public IPC types. Requests carry neither key material nor caller identity.
//! The wire codec is independent of endpoint and caller authentication.

macro_rules! identifier {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(pub [u8; 16]);
    )+};
}

identifier!(
    VaultId, ResourceId, SessionId, RequestId, ProfileId, VersionId
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    View,
    Edit,
    Create,
    Delete,
    Export,
    Restore,
    ManageSharing,
    ManagePolicy,
    DatabaseRead,
    DatabaseWrite,
    DatabaseAdmin,
    Backup,
    BrowseMetadata,
    DatabaseCreate,
    DatabaseUpdate,
    DatabaseDelete,
    DatabaseBackup,
    DatabaseRestore,
}

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub version: u16,
    pub id: RequestId,
    pub command: Command,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Status,
    SessionStatus {
        session: SessionId,
    },
    Lock {
        session: SessionId,
    },
    /// Metadata-only authorization query; this never returns document contents.
    CheckAccess {
        session: SessionId,
        vault: VaultId,
        resource: ResourceId,
        operation: Operation,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    UnsupportedVersion,
    AccessDenied,
    Unavailable,
}

pub mod bootstrap;
pub mod broker;
pub mod database;
pub mod document;
pub mod folder;
#[cfg(any(windows, test))]
mod installation;
pub mod prompt;
pub mod sharing;
pub mod wire;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response {
    pub id: RequestId,
    pub outcome: Result<Success, ErrorCode>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Success {
    ServiceResponding,
    RevocationStarted,
    AccessAllowed,
    AwaitingApproval,
    SessionActive,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows;
