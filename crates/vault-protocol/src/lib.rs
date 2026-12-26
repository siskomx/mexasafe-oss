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

/// Whether `folder` is in the signed-in user's OneDrive, which removes locked
/// files from other devices and keeps readable copies online.
// ponytail: OneDrive only, because Windows moves Documents there by default;
// read SyncRootManager in the registry if other sync apps need the warning.
pub fn in_onedrive(folder: &str) -> bool {
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .any(|root| inside(folder, &root))
}

fn inside(folder: &str, root: &str) -> bool {
    let parts = |path: &str| {
        path.split(['\\', '/'])
            .filter(|part| !part.is_empty())
            .map(str::to_lowercase)
            .collect::<Vec<_>>()
    };
    let root = parts(root);
    !root.is_empty() && parts(folder).starts_with(&root)
}

#[cfg(test)]
#[test]
fn a_folder_is_inside_a_sync_folder_only_by_whole_names() {
    let root = r"C:\Users\me\OneDrive";
    assert!(inside(r"c:\users\ME\onedrive\Documents\Work", root));
    assert!(inside(root, r"C:\Users\me\OneDrive\"));
    assert!(!inside(r"C:\Users\me\OneDrive Backup", root));
    assert!(!inside(r"C:\Users\me", root));
    assert!(!inside(root, ""));
}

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
