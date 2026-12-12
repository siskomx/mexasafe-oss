//! Review and enumerate the exact sealed tree before a plaintext release.

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

use crate::windows_security::{caller_available_disk_bytes, local_volume_allocation_unit};
use sha2::{Digest, Sha256};

use super::{
    DocumentError, Head, MAX_DIRECTORY_DEPTH, ManifestId, ProtectedStore, Target,
    valid_windows_file_name, walk,
};

mod stage;
pub(crate) use stage::{
    EncryptedStopStage, StopStageIdentity, bind_stop_destination, directory_identity,
    stop_stage_path,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StopTree {
    pub(crate) head: Head,
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    directories: u64,
}

impl StopTree {
    pub(crate) fn digest(&self, original: &str) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe return protected folder as plaintext v1\0");
        digest.update(self.head.sequence.to_le_bytes());
        digest.update(self.head.root.directory);
        digest.update(self.head.root.revision);
        digest.update(self.files.to_le_bytes());
        digest.update(self.bytes.to_le_bytes());
        digest.update(self.directories.to_le_bytes());
        digest.update(original.as_bytes());
        digest.finalize().into()
    }

    pub(crate) fn check_space(&self, parent: &Path) -> Result<(), StopSpaceError> {
        let free = caller_available_disk_bytes(parent).map_err(StopSpaceError::Io)?;
        let cluster = local_volume_allocation_unit(parent).map_err(StopSpaceError::Io)?;
        // One allocation unit per file covers rounding. Account for directories as well.
        let required = self
            .files
            .checked_add(self.directories)
            .and_then(|items| items.checked_mul(cluster))
            .and_then(|overhead| self.bytes.checked_add(overhead))
            .ok_or(StopSpaceError::Insufficient {
                required: u64::MAX,
                free,
            })?;
        if free < required {
            return Err(StopSpaceError::Insufficient { required, free });
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum StopSpaceError {
    Io(io::Error),
    Insufficient { required: u64, free: u64 },
}

impl std::fmt::Display for StopSpaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(
                f,
                "Could not check the original volume’s free space: {error}"
            ),
            Self::Insufficient { required, free } => {
                write!(
                    f,
                    "The original volume needs {required} bytes for this tree, but only {free} bytes are free."
                )
            }
        }
    }
}

impl std::error::Error for StopSpaceError {}

impl ProtectedStore<'_> {
    pub(crate) fn review_stop_tree(&self) -> Result<StopTree, DocumentError> {
        let head = self.head()?;
        let mut review = StopTree {
            head,
            files: 0,
            bytes: 0,
            directories: 1,
        };
        self.walk_stop_tree(head, |_, target| {
            match target {
                Target::Directory(_) => {
                    review.directories = review
                        .directories
                        .checked_add(1)
                        .ok_or(DocumentError::InvalidLocation)?;
                }
                Target::File { length, .. } => {
                    review.files = review
                        .files
                        .checked_add(1)
                        .ok_or(DocumentError::InvalidLocation)?;
                    review.bytes = review
                        .bytes
                        .checked_add(*length)
                        .ok_or(DocumentError::InvalidLocation)?;
                }
            }
            Ok(())
        })?;
        Ok(review)
    }

    pub(crate) fn walk_stop_tree(
        &self,
        head: Head,
        mut visit: impl FnMut(&Path, &Target) -> Result<(), DocumentError>,
    ) -> Result<(), DocumentError> {
        if self.head()? != head {
            return Err(DocumentError::StaleVersion);
        }
        let (_, root, _) = walk(self.store, self.key, head.root, self.route)?;
        let mut seen = BTreeSet::new();
        self.walk_stop_directory(
            root,
            &mut PathBuf::new(),
            self.route.len(),
            &mut seen,
            &mut visit,
        )
    }

    fn walk_stop_directory(
        &self,
        directory: ManifestId,
        relative: &mut PathBuf,
        depth: usize,
        seen: &mut BTreeSet<[u8; 16]>,
        visit: &mut impl FnMut(&Path, &Target) -> Result<(), DocumentError>,
    ) -> Result<(), DocumentError> {
        if depth > MAX_DIRECTORY_DEPTH || !seen.insert(directory.directory) {
            return Err(DocumentError::InvalidLocation);
        }
        let mut names = BTreeSet::new();
        for entry in self.store.read_directory(self.key, directory)? {
            let name = entry.name.as_str();
            if !valid_windows_file_name(name)
                || !names.insert(
                    vault_protocol::document::edit_workspace::workspace_stream_key(name)
                        .as_str()
                        .to_owned(),
                )
            {
                return Err(DocumentError::InvalidLocation);
            }
            relative.push(name);
            visit(relative, &entry.target)?;
            if let Target::Directory(child) = entry.target {
                self.walk_stop_directory(child, relative, depth + 1, seen, visit)?;
            }
            relative.pop();
        }
        Ok(())
    }
}
