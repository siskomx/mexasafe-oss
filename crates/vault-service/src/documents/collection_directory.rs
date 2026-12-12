//! Build private manifest changes beneath the approved workspace directory.

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, ManifestId, Name, Target},
    sqlite::{self, VersionWrite},
};
use vault_protocol::broker::export::valid_windows_file_name;

use super::{DocumentError, MAX_DIRECTORY_DEPTH, WorkspaceDirectory, stage_snapshot, unique_entry};

pub(super) struct CollectionDirectory {
    pub(super) id: ManifestId,
    pub(super) entries: Vec<Entry>,
    children: Vec<Self>,
}

impl CollectionDirectory {
    pub(super) fn new(id: ManifestId, entries: Vec<Entry>) -> Self {
        Self {
            id,
            entries,
            children: Vec::new(),
        }
    }

    pub(super) fn at_path(
        &mut self,
        path: &str,
        write: &VersionWrite<'_>,
        key: &CollectionKey,
    ) -> Result<&mut Self, DocumentError> {
        if path.is_empty() {
            return Ok(self);
        }
        let mut seen = vec![self.id.directory];
        let mut current = self;
        for (depth, name) in path.split('\\').enumerate() {
            if depth >= MAX_DIRECTORY_DEPTH || !valid_windows_file_name(name) {
                return Err(DocumentError::InvalidLocation);
            }
            let index = unique_entry(&current.entries, |entry| {
                entry.name.matches_case_insensitively(name)
            })?;
            let Target::Directory(child) = current.entries[index].target else {
                return Err(DocumentError::InvalidLocation);
            };
            if seen.contains(&child.directory) {
                return Err(DocumentError::InvalidLocation);
            }
            seen.push(child.directory);
            let index =
                if let Some(index) = current.children.iter().position(|node| node.id == child) {
                    index
                } else {
                    let index = current.children.len();
                    current
                        .children
                        .push(Self::new(child, write.read_directory(key, child)?));
                    index
                };
            current = &mut current.children[index];
        }
        Ok(current)
    }

    pub(super) fn create_child(
        &mut self,
        new: &WorkspaceDirectory<'_>,
        write: &VersionWrite<'_>,
        key: &CollectionKey,
    ) -> Result<(), DocumentError> {
        let (parent, leaf) = new.path.rsplit_once('\\').unwrap_or(("", new.path));
        if new.path.starts_with('\\') || !valid_windows_file_name(leaf) {
            return Err(DocumentError::InvalidLocation);
        }
        let parent = self.at_path(parent, write, key)?;
        if parent.id.directory != new.parent {
            return Err(DocumentError::StaleVersion);
        }
        if parent
            .entries
            .iter()
            .any(|entry| entry.name.matches_case_insensitively(leaf))
        {
            return Err(DocumentError::NameOccupied);
        }
        let name = Name::new(leaf).map_err(sqlite::Error::Manifest)?;
        let id = ManifestId {
            directory: new.directory,
            revision: [0; 16],
        };
        let index = parent
            .entries
            .partition_point(|entry| entry.name.as_str() < leaf);
        parent.entries.insert(
            index,
            Entry {
                name,
                target: Target::Directory(id),
            },
        );
        parent.children.push(Self::new(id, Vec::new()));
        Ok(())
    }

    pub(super) fn remove_empty_child(
        &mut self,
        removed: &WorkspaceDirectory<'_>,
        write: &VersionWrite<'_>,
        key: &CollectionKey,
    ) -> Result<(), DocumentError> {
        let (parent, leaf) = removed.path.rsplit_once('\\').unwrap_or(("", removed.path));
        if removed.path.starts_with('\\') || !valid_windows_file_name(leaf) {
            return Err(DocumentError::InvalidLocation);
        }
        let parent = self.at_path(parent, write, key)?;
        if parent.id.directory != removed.parent {
            return Err(DocumentError::StaleVersion);
        }
        let index = unique_entry(&parent.entries, |entry| {
            entry.name.matches_case_insensitively(leaf)
        })?;
        let Target::Directory(id) = parent.entries[index].target else {
            return Err(DocumentError::InvalidLocation);
        };
        if id.directory != removed.directory {
            return Err(DocumentError::StaleVersion);
        }
        let empty = if let Some(child) = parent.children.iter().find(|child| child.id == id) {
            child.entries.is_empty()
        } else {
            write.read_directory(key, id)?.is_empty()
        };
        if !empty {
            return Err(DocumentError::DirectoryNotEmpty);
        }
        parent.entries.remove(index);
        parent.children.retain(|child| child.id != id);
        Ok(())
    }

    pub(super) fn seal_children(
        mut self,
        write: &VersionWrite<'_>,
        key: &CollectionKey,
    ) -> Result<Vec<Entry>, DocumentError> {
        for child in self.children {
            let previous = child.id;
            let index = unique_entry(
                &self.entries,
                |entry| matches!(entry.target, Target::Directory(id) if id == previous),
            )?;
            let entries = child.seal_children(write, key)?;
            let replacement = stage_snapshot(write, key, previous, &entries)?;
            self.entries[index].target = Target::Directory(replacement);
        }
        Ok(self.entries)
    }
}
