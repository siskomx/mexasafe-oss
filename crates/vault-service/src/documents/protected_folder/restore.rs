use sha2::{Digest, Sha256};
use std::io;
use vault_protocol::broker::protected_history::{PAGE_LIMIT, Page};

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
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe protected file restore review v1\0");
        for head in [self.current, self.retained] {
            digest.update(head.sequence.to_le_bytes());
            digest.update(head.root.directory);
            digest.update(head.root.revision);
        }
        digest.update(self.path.as_bytes());
        digest.finalize().into()
    }
}

impl ProtectedStore<'_> {
    pub(crate) fn file_history(
        &self,
        path: &str,
        before: Option<u64>,
    ) -> Result<Page, DocumentError> {
        self.validate_depth(path)?;
        let (parent, leaf) = parent_and_leaf(path)?;
        let current = self.head()?;
        let mut head = match before {
            None => current,
            Some(before) if before > 0 && before <= current.sequence => {
                self.store.head_at(self.key, before)?
            }
            Some(_) => return Err(DocumentError::StaleVersion),
        };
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
            let Some(previous) = self.store.previous_head(self.key, head)? else {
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
            .previous_head(self.key, head)?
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
        let (parent, leaf) = parent_and_leaf(path)?;
        let head = self.head()?;
        if retained == 0 || retained >= current || current != head.sequence {
            return Err(DocumentError::StaleVersion);
        }
        let retained = self.store.head_at(self.key, retained)?;
        let previous_entries = self.entries_at(retained, parent)?;
        let previous = file_at(&previous_entries, leaf)?.ok_or(DocumentError::MissingDocument)?;
        let current_entries = self.entries_at(head, parent)?;
        let active = file_at(&current_entries, leaf)?;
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
            || write.head_at(self.key, review.retained.sequence)? != review.retained
        {
            return Err(DocumentError::StaleVersion);
        }
        let (ancestors, root_id, entries) =
            walk_directories(review.current.root, self.route, |id| {
                write.read_directory(self.key, id)
            })?;
        let mut root = CollectionDirectory::new(root_id, entries);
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
