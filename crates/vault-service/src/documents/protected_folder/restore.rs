use sha2::{Digest, Sha256};
use std::io;
use vault_protocol::broker::protected_history::{COPY_FOLDER, PAGE_LIMIT, Page, WHOLE_FOLDER};

use super::*;

/// One protected path and the two sealed roots selected for its restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileRestoreReview {
    pub(crate) path: String,
    pub(crate) current: Head,
    pub(crate) retained: Head,
    pub(crate) resource: ResourceId,
    pub(crate) base_version: VersionId,
    pub(crate) retained_version: VersionId,
    pub(crate) deleted: bool,
}

impl FileRestoreReview {
    pub(crate) fn whole_folder(&self) -> bool {
        matches!(self.path.as_str(), WHOLE_FOLDER | COPY_FOLDER)
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        if self.whole_folder() {
            digest.update(b"Mexasafe protected folder restore review v1\0");
        } else {
            digest.update(b"Mexasafe protected file restore review v1\0");
        }
        for head in [self.current, self.retained] {
            digest.update(head.sequence.to_le_bytes());
            digest.update(head.root.directory);
            digest.update(head.root.revision);
        }
        digest.update(self.path.as_bytes());
        digest.finalize().into()
    }
}

/// Stage the complete tree in one transaction with independent object and
/// directory IDs. A failed copy must never publish a partial subtree.
fn copy_tree(
    write: &VersionWrite<'_>,
    key: &CollectionKey,
    source: ManifestId,
    depth: usize,
    current: &impl Fn() -> bool,
) -> Result<ManifestId, DocumentError> {
    if depth > MAX_DIRECTORY_DEPTH || !current() {
        return Err(DocumentError::InvalidLocation);
    }
    let mut entries = write.read_directory(key, source)?;
    for entry in &mut entries {
        entry.target = match &entry.target {
            Target::Directory(child) => {
                Target::Directory(copy_tree(write, key, *child, depth + 1, current)?)
            }
            file => write.stage_copy_to(
                key,
                file,
                ResourceId(new_id()?),
                VersionId(new_id()?),
                || {
                    if current() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::Interrupted.into())
                    }
                },
            )?,
        };
    }
    let destination = ManifestId {
        directory: new_id()?,
        revision: new_id()?,
    };
    write.stage_directory(key, destination, &entries)?;
    Ok(destination)
}

pub(crate) enum FolderPublication<'a> {
    Restore(vault_core::storage::sqlite::PreparedCollectionRestore<'a>),
    Copy(VersionWrite<'a>, PreparedCommit),
}

impl FolderPublication<'_> {
    pub(crate) fn publish(self) -> Result<Head, vault_core::storage::sqlite::Error> {
        match self {
            Self::Restore(change) => change.publish(),
            Self::Copy(write, prepared) => write.publish(prepared),
        }
    }
}

impl ProtectedStore<'_> {
    pub(crate) fn prepare_folder_recovery(
        &mut self,
        review: &FileRestoreReview,
        current: impl Fn() -> bool,
    ) -> Result<FolderPublication<'_>, DocumentError> {
        if !review.whole_folder() || !self.route.is_empty() {
            return Err(DocumentError::InvalidLocation);
        }
        let write = self.store.begin_version_write()?;
        if review.path == WHOLE_FOLDER {
            return Ok(FolderPublication::Restore(
                write.prepare_collection_restore(
                    self.key,
                    review.current,
                    review.retained,
                    current,
                )?,
            ));
        }
        if write.head(self.key)? != Some(review.current)
            || write.head_at(self.key, review.retained.sequence)? != review.retained
            || review.retained.sequence >= review.current.sequence
        {
            return Err(DocumentError::StaleVersion);
        }
        let name = format!("Recovered {}", review.retained.sequence);
        let mut root = CollectionDirectory::new(
            review.current.root,
            write.read_directory(self.key, review.current.root)?,
        );
        require_absent(entry_index(&root.entries, &name)?)?;
        let copied = copy_tree(&write, self.key, review.retained.root, 1, &current)?;
        insert(&mut root, &name, Target::Directory(copied))?;
        let root = stage_changed_route(&write, self.key, Vec::new(), root.id, &root.entries)?;
        let prepared = write.prepare(self.key, review.current, root)?;
        Ok(FolderPublication::Copy(write, prepared))
    }

    pub(crate) fn history_contents(
        &self,
        directory: &str,
        retained: u64,
        offset: u32,
    ) -> Result<vault_protocol::broker::protected_history::Contents, DocumentError> {
        use vault_protocol::broker::protected_history::{Contents, HistoricalEntry};
        let current = self.head()?;
        if retained == 0 || retained >= current.sequence || !self.route.is_empty() {
            return Err(DocumentError::StaleVersion);
        }
        let prior = self.entries_at(self.store.head_at(self.key, retained)?, directory)?;
        let live = match self.entries_at(current, directory) {
            Ok(entries) => entries,
            Err(DocumentError::MissingDocument | DocumentError::InvalidLocation) => Vec::new(),
            Err(error) => return Err(error),
        };
        let remaining = prior
            .get(offset as usize..)
            .ok_or(DocumentError::InvalidLocation)?;
        let mut entries = Vec::new();
        for entry in remaining.iter().take(PAGE_LIMIT) {
            let name = entry.name.as_str();
            let saved_at = match &entry.target {
                Target::File { created_at, .. } => *created_at,
                Target::Directory(_) => None,
            };
            let active = entry_index(&live, name)?.map(|i| &live[i].target);
            entries.push(HistoricalEntry {
                name: name.to_owned(),
                directory: matches!(entry.target, Target::Directory(_)),
                missing: active.is_none(),
                changed: active.is_some_and(|target| target != &entry.target),
                saved_at,
            });
        }
        Ok(Contents {
            current: current.sequence,
            more: remaining.len() > entries.len(),
            entries,
        })
    }

    pub(crate) fn file_history(
        &self,
        path: &str,
        before: Option<u64>,
    ) -> Result<Page, DocumentError> {
        self.validate_depth(path)?;
        let current = self.head()?;
        let mut head = match before {
            None => current,
            Some(before) if before > 0 && before <= current.sequence => {
                self.store.file_head_at(self.key, before)?
            }
            Some(_) => return Err(DocumentError::StaleVersion),
        };
        if matches!(path, WHOLE_FOLDER | COPY_FOLDER) {
            if !self.route.is_empty() {
                return Err(DocumentError::InvalidLocation);
            }
            let mut revisions = Vec::new();
            let mut saved_at = Vec::new();
            while revisions.len() < PAGE_LIMIT {
                let Some(previous) = self.store.previous_head(self.key, head)? else {
                    break;
                };
                revisions.push(previous.sequence);
                saved_at.push(self.store.checkpoint_time(self.key, previous)?);
                head = previous;
            }
            let next_before = self
                .store
                .previous_head(self.key, head)?
                .map(|_| head.sequence);
            return Ok(Page {
                current: current.sequence,
                next_before,
                saved_at,
                revisions,
            });
        }
        let (parent, leaf) = parent_and_leaf(path)?;
        let current_target = self.file_at_head(current, parent, leaf)?;
        let mut last_target = if before.is_none() {
            current_target.clone()
        } else {
            self.file_at_head(head, parent, leaf)?
        };
        let mut revisions = Vec::new();
        let mut saved_at = Vec::new();
        // Bound work per request when long stretches of history concern other files.
        for _ in 0..128 {
            let Some(previous) = self.store.previous_file_head(self.key, head)? else {
                return Ok(Page {
                    current: current.sequence,
                    next_before: None,
                    revisions,
                    saved_at,
                });
            };
            let target = self.file_at_head(previous, parent, leaf)?;
            if let Some(Target::File { created_at, .. }) = &target
                && target != last_target
                && target != current_target
            {
                revisions.push(previous.sequence);
                saved_at.push(*created_at);
            }
            last_target = target;
            head = previous;
            if revisions.len() == PAGE_LIMIT {
                break;
            }
        }
        let next_before = self
            .store
            .previous_file_head(self.key, head)?
            .map(|_| head.sequence);
        Ok(Page {
            current: current.sequence,
            next_before,
            revisions,
            saved_at,
        })
    }

    fn file_at_head(
        &self,
        head: Head,
        parent: &str,
        leaf: &str,
    ) -> Result<Option<Target>, DocumentError> {
        match self.entries_at(head, parent) {
            Ok(entries) => Ok(file_at(&entries, leaf)?.cloned()),
            Err(DocumentError::MissingDocument) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn review_file_restore(
        &self,
        path: &str,
        current: u64,
        retained: u64,
    ) -> Result<FileRestoreReview, DocumentError> {
        self.validate_depth(path)?;
        let head = self.head()?;
        if retained == 0 || retained >= current || current != head.sequence {
            return Err(DocumentError::StaleVersion);
        }
        // Kept trees hold single files, so only a full root can restore a folder.
        let retained = if matches!(path, WHOLE_FOLDER | COPY_FOLDER) {
            self.store.head_at(self.key, retained)?
        } else {
            self.store.file_head_at(self.key, retained)?
        };
        if matches!(path, WHOLE_FOLDER | COPY_FOLDER) {
            if !self.route.is_empty() || head.root.directory != retained.root.directory {
                return Err(DocumentError::InvalidLocation);
            }
            return Ok(FileRestoreReview {
                path: path.to_owned(),
                current: head,
                retained,
                resource: ResourceId(head.root.directory),
                base_version: VersionId(head.root.revision),
                retained_version: VersionId(retained.root.revision),
                deleted: false,
            });
        }
        let (parent, leaf) = parent_and_leaf(path)?;
        let previous_entries = self.entries_at(retained, parent)?;
        let previous = file_at(&previous_entries, leaf)?.ok_or(DocumentError::MissingDocument)?;
        let live = self.file_at_head(head, parent, leaf)?;
        let active = live.as_ref();
        if active == Some(previous) {
            return Err(DocumentError::StaleVersion);
        }
        let deleted = active.is_none();
        let base = match active {
            Some(base) => base.clone(),
            None => {
                let mut ancestor = head;
                loop {
                    ancestor = self
                        .store
                        .previous_head(self.key, ancestor)?
                        .ok_or(DocumentError::MissingDocument)?;
                    if let Some(target) = self.file_at_head(ancestor, parent, leaf)? {
                        break target;
                    }
                }
            }
        };
        let Target::File {
            object: resource,
            version: base_version,
            ..
        } = base
        else {
            return Err(DocumentError::InvalidLocation);
        };
        let Target::File {
            version: retained_version,
            ..
        } = *previous
        else {
            return Err(DocumentError::InvalidLocation);
        };
        Ok(FileRestoreReview {
            path: path.to_owned(),
            current: head,
            retained,
            resource,
            base_version,
            retained_version,
            deleted,
        })
    }

    /// Stage and verify a new encrypted revision from the reviewed historical
    /// path. The caller must publish under its one-shot restore authority.
    pub(crate) fn restore_file(
        &mut self,
        review: &FileRestoreReview,
        check: impl FnMut() -> io::Result<()>,
        publish: impl FnOnce(VersionWrite<'_>, PreparedCommit) -> Result<Head, DocumentError>,
    ) -> Result<super::super::SavedVersion, DocumentError> {
        if review.whole_folder() {
            return Err(DocumentError::InvalidLocation);
        }
        if self.review_file_restore(
            &review.path,
            review.current.sequence,
            review.retained.sequence,
        )? != *review
        {
            return Err(DocumentError::StaleVersion);
        }
        let (parent, leaf) = parent_and_leaf(&review.path)?;
        let retained = self.entries_at(review.retained, parent)?;
        let source = file_at(&retained, leaf)?.ok_or(DocumentError::MissingDocument)?;
        let write = self.store.begin_version_write()?;
        if write.head(self.key)? != Some(review.current)
            || write.file_head_at(self.key, review.retained.sequence)? != review.retained
        {
            return Err(DocumentError::StaleVersion);
        }
        let (ancestors, root_id, entries) =
            walk_directories(review.current.root, self.route, |id| {
                write.read_directory(self.key, id)
            })?;
        let mut root = CollectionDirectory::new(root_id, entries);
        // A deleted subtree may have no live parent. Rebuild only the
        // reviewed path in this transaction, never replacing a conflicting file.
        let mut prefix = String::new();
        for part in parent.split('\\').filter(|part| !part.is_empty()) {
            let node = root.at_path(&prefix, &write, self.key)?;
            let missing = entry_index(&node.entries, part)?.is_none();
            let parent_id = node.id.directory;
            if !prefix.is_empty() {
                prefix.push('\\');
            }
            prefix.push_str(part);
            if missing {
                root.create_child(
                    &super::super::WorkspaceDirectory {
                        path: &prefix,
                        parent: parent_id,
                        directory: new_id()?,
                        remove: false,
                    },
                    &write,
                    self.key,
                )?;
            }
        }
        let directory = root.at_path(parent, &write, self.key)?;
        let current = file_at(&directory.entries, leaf)?;
        let object = match current {
            Some(Target::File { object, .. }) => *object,
            // The deleted object may still exist at another path after a
            // rename. A fresh ID keeps the two files independent.
            _ => ResourceId(new_id()?),
        };
        let next = VersionId(new_id()?);
        let restored = write.stage_copy_to(self.key, source, object, next, check)?;
        if let Some(index) = entry_index(&directory.entries, leaf)? {
            directory.entries[index].target = restored;
        } else {
            insert(directory, leaf, restored)?;
        }
        let entries = root.seal_children(&write, self.key)?;
        let root = stage_changed_route(&write, self.key, ancestors, root_id, &entries)?;
        let prepared = write.prepare(self.key, review.current, root)?;
        let head = publish(write, prepared)?;
        Ok(super::super::SavedVersion {
            head,
            version: next,
        })
    }
}

fn file_at<'a>(entries: &'a [Entry], leaf: &str) -> Result<Option<&'a Target>, DocumentError> {
    match entry_index(entries, leaf)?.map(|index| &entries[index].target) {
        found @ (None | Some(Target::File { .. })) => Ok(found),
        Some(Target::Directory(_)) => Err(DocumentError::InvalidLocation),
    }
}
