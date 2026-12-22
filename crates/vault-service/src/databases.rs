//! Service-owned typed database operations on approved resources.

pub(crate) mod approval;
mod endpoint;
pub mod postgres;
pub(crate) mod server_setup;
pub(crate) mod sql_server;
pub mod sqlite;
pub use endpoint::DispatchError;

use std::{
    io::{self, Read},
    path::PathBuf,
};

use vault_core::storage::envelope::CollectionIdentity;
use vault_protocol::ProfileId;

/// Protected configuration for the approved connector image. Launch-time
/// qualification must verify this image and pin the resulting process.
pub struct ConnectorProfile {
    pub profile: ProfileId,
    pub executable: PathBuf,
    pub label: String,
    pub sha256: [u8; 32],
}

impl ConnectorProfile {
    pub fn matches_image(&self, bytes: impl Read) -> io::Result<bool> {
        crate::application_image::matches_digest(bytes, self.sha256)
    }
}

pub struct ConfiguredDatabase {
    pub collection: CollectionIdentity,
    pub connector: ProfileId,
    pub label: String,
}
