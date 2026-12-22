//! Immutable store operations scoped to one protected-folder mount.

mod conversion;
mod restore;
#[cfg(any(
    test,
    all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
))]
pub(crate) mod shared_file;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod stop;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use stop::{
    EncryptedStopStage, StopSpaceError, StopStageIdentity, StopTree, bind_stop_destination,
    directory_identity, stop_stage_path,
};
#[cfg(test)]
mod revision_cost;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use conversion::{ConversionError, protect_windows_folder};
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use restore::{FileRestoreReview, FolderPublication};

use std::io::{Read, Write};

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, LastWriteTime, ManifestId, Name, Target},
    sqlite::{Head, PreparedCommit, Store, VersionWrite},
};
use vault_protocol::{ResourceId, VersionId, broker::export::valid_windows_file_name};

use super::{
    DocumentError, MAX_DIRECTORY_DEPTH, collection_directory::CollectionDirectory, fresh_id,
    stage_changed_route, walk, walk_directories,
};

/// Operations carry the immutable target observed when the mount obtained
/// its handle. A stale handle must never write to another file at its path.
pub(crate) enum Change<'a> {
    NewFile(&'a str),
    NewDirectory(&'a str),
    Save {
        path: &'a str,
        expected: &'a Target,
        length: u64,
        plaintext: &'a mut dyn Read,
        last_write_time: Option<LastWriteTime>,
    },
    Rename {
        source: &'a str,
        expected: &'a Target,
        destination: &'a str,
        replace: bool,
    },
    Delete {
        path: &'a str,
        expected: &'a Target,
    },
}

pub(crate) struct ProtectedStore<'a> {
    pub(crate) store: &'a mut Store,
    pub(crate) key: &'a CollectionKey,
    /// Authenticated stable directory IDs from the collection root to the mount root.
    pub(crate) route: &'a [[u8; 16]],
}

impl ProtectedStore<'_> {
    pub(crate) fn entries(&self, path: &str) -> Result<Vec<Entry>, DocumentError> {
        self.entries_at(self.head()?, path)
    }

    fn entries_at(&self, head: Head, path: &str) -> Result<Vec<Entry>, DocumentError> {
        let (_, mut directory, mut entries) = walk(self.store, self.key, head.root, self.route)?;
        self.validate_depth(path)?;
        if !path.is_empty() {
            let mut seen: Vec<_> = self.route.to_vec();
            seen.push(head.root.directory);
            for name in path.split('\\') {
                if !valid_windows_file_name(name) {
                    return Err(DocumentError::InvalidLocation);
                }
                let Target::Directory(child) = entries
                    [entry_index(&entries, name)?.ok_or(DocumentError::MissingDocument)?]
                .target
                else {
                    return Err(DocumentError::InvalidLocation);
                };
                if child.directory == directory.directory || seen.contains(&child.directory) {
                    return Err(DocumentError::InvalidLocation);
                }
                seen.push(child.directory);
                directory = child;
                entries = self.store.read_directory(self.key, child)?;
            }
        }
        Ok(entries)
    }

    pub(crate) fn entry(&self, path: &str) -> Result<Option<Entry>, DocumentError> {
        let (parent, leaf) = parent_and_leaf(path)?;
        let mut entries = self.entries(parent)?;
        Ok(entry_index(&entries, leaf)?.map(|index| entries.swap_remove(index)))
    }

    pub(crate) fn read(&self, target: &Target, output: impl Write) -> Result<(), DocumentError> {
        self.store.read_object(self.key, target, output)?;
        Ok(())
    }

    /// The caller must publish inside its live authority guard. Staging and
    /// streaming happen before that guard so lock can revoke a pending save.
    pub(crate) fn change(
        &mut self,
        change: Change<'_>,
        publish: impl FnOnce(VersionWrite<'_>, PreparedCommit) -> Result<Head, DocumentError>,
    ) -> Result<Option<Target>, DocumentError> {
        let (path, destination) = match change {
            Change::NewFile(path)
            | Change::NewDirectory(path)
            | Change::Save { path, .. }
            | Change::Delete { path, .. } => (path, None),
            Change::Rename {
                source,
                destination,
                ..
            } => (source, Some(destination)),
        };
        self.validate_depth(path)?;
        if let Some(destination) = destination {
            self.validate_depth(destination)?;
        }
        let (parent, leaf) = parent_and_leaf(path)?;
        let transaction = self.store.begin_version_write()?;
        let head = transaction
            .head(self.key)?
            .ok_or(DocumentError::MissingDocument)?;
        let (ancestors, root_id, entries) = walk_directories(head.root, self.route, |id| {
            transaction.read_directory(self.key, id)
        })?;
        let mut root = CollectionDirectory::new(root_id, entries);
        let directory = root.at_path(parent, &transaction, self.key)?;
        let index = entry_index(&directory.entries, leaf)?;
        let result = match change {
            Change::NewFile(_) => {
                require_absent(index)?;
                let target = transaction.stage_object(
                    self.key,
                    ResourceId(new_id()?),
                    VersionId(new_id()?),
                    0,
                    std::io::empty(),
                )?;
                insert(directory, leaf, target.clone())?;
                Some(target)
            }
            Change::NewDirectory(_) => {
                require_absent(index)?;
                let id = ManifestId {
                    directory: new_id()?,
                    revision: new_id()?,
                };
                transaction.stage_directory(self.key, id, &[])?;
                let target = Target::Directory(id);
                insert(directory, leaf, target.clone())?;
                Some(target)
            }
            Change::Save {
                expected,
                length,
                plaintext,
                last_write_time,
                ..
            } => {
                let index = require_current(&directory.entries, index, expected)?;
                let Target::File { object, .. } = *expected else {
                    return Err(DocumentError::InvalidLocation);
                };
                let mut target = transaction.stage_object(
                    self.key,
                    object,
                    VersionId(new_id()?),
                    length,
                    plaintext,
                )?;
                if let Target::File {
                    last_write_time: time,
                    ..
                } = &mut target
                {
                    *time = last_write_time;
                }
                directory.entries[index].target = target.clone();
                Some(target)
            }
            Change::Rename {
                expected,
                destination,
                replace,
                ..
            } => {
                let index = require_current(&directory.entries, index, expected)?;
                let (destination_parent, destination_leaf) = parent_and_leaf(destination)?;
                if matches!(expected, Target::Directory(_))
                    && location_is_within(destination_parent, path)
                {
                    return Err(DocumentError::InvalidLocation);
                }
                let moved = directory.entries.remove(index);
                let destination = root.at_path(destination_parent, &transaction, self.key)?;
                if let Some(occupied) = entry_index(&destination.entries, destination_leaf)? {
                    if !replace
                        || matches!(expected, Target::Directory(_))
                        || matches!(destination.entries[occupied].target, Target::Directory(_))
                    {
                        return Err(DocumentError::NameOccupied);
                    }
                    destination.entries.remove(occupied);
                }
                insert(destination, destination_leaf, moved.target.clone())?;
                Some(moved.target)
            }
            Change::Delete { expected, .. } => {
                let index = require_current(&directory.entries, index, expected)?;
                if let Target::Directory(id) = directory.entries[index].target
                    && !transaction.read_directory(self.key, id)?.is_empty()
                {
                    return Err(DocumentError::DirectoryNotEmpty);
                }
                directory.entries.remove(index);
                None
            }
        };
        let entries = root.seal_children(&transaction, self.key)?;
        let root = stage_changed_route(&transaction, self.key, ancestors, root_id, &entries)?;
        let prepared = transaction.prepare(self.key, head, root)?;
        publish(transaction, prepared)?;
        Ok(result)
    }

    fn head(&self) -> Result<Head, DocumentError> {
        self.store
            .head(self.key)?
            .ok_or(DocumentError::MissingDocument)
    }

    fn validate_depth(&self, path: &str) -> Result<(), DocumentError> {
        let depth = self.route.len()
            + if path.is_empty() {
                0
            } else {
                path.split('\\').count()
            };
        if depth > MAX_DIRECTORY_DEPTH {
            return Err(DocumentError::InvalidLocation);
        }
        Ok(())
    }
}

fn parent_and_leaf(path: &str) -> Result<(&str, &str), DocumentError> {
    let (parent, leaf) = path.rsplit_once('\\').unwrap_or(("", path));
    if path.starts_with('\\') || !valid_windows_file_name(leaf) {
        return Err(DocumentError::InvalidLocation);
    }
    Ok((parent, leaf))
}

fn entry_index(entries: &[Entry], leaf: &str) -> Result<Option<usize>, DocumentError> {
    let mut matches = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.name.matches_case_insensitively(leaf));
    let found = matches.next().map(|(index, _)| index);
    if matches.next().is_some() {
        return Err(DocumentError::NameOccupied);
    }
    Ok(found)
}

fn require_absent(index: Option<usize>) -> Result<(), DocumentError> {
    if index.is_some() {
        return Err(DocumentError::NameOccupied);
    }
    Ok(())
}

fn require_current(
    entries: &[Entry],
    index: Option<usize>,
    expected: &Target,
) -> Result<usize, DocumentError> {
    index
        .filter(|&index| match (&entries[index].target, expected) {
            (Target::Directory(current), Target::Directory(opened)) => {
                current.directory == opened.directory
            }
            (current, opened) => current == opened,
        })
        .ok_or(DocumentError::StaleVersion)
}

fn insert(
    directory: &mut CollectionDirectory,
    leaf: &str,
    target: Target,
) -> Result<(), DocumentError> {
    let name = Name::new(leaf).map_err(vault_core::storage::sqlite::Error::Manifest)?;
    let index = directory
        .entries
        .partition_point(|entry| entry.name.as_str() < leaf);
    directory.entries.insert(index, Entry { name, target });
    Ok(())
}

fn location_is_within(path: &str, parent: &str) -> bool {
    let key = vault_protocol::document::edit_workspace::workspace_stream_key;
    let candidate = key(path);
    let ancestor = key(parent);
    candidate == ancestor
        || candidate
            .strip_prefix(ancestor.as_str())
            .is_some_and(|tail| tail.starts_with('\\'))
}

fn new_id() -> Result<[u8; 16], DocumentError> {
    fresh_id().map_err(DocumentError::Entropy)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use vault_core::storage::envelope::CollectionIdentity;
    use vault_protocol::VaultId;

    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn publish(write: VersionWrite<'_>, prepared: PreparedCommit) -> Result<Head, DocumentError> {
        Ok(write.publish(prepared)?)
    }

    #[test]
    fn protected_store_publishes_changes_and_preserves_prior_sealed_heads() {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-protected-folder-{:032x}.db",
            u128::from_le_bytes(new_id().unwrap()),
        )));
        let identity = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let mut store = Store::create(&scratch.0, identity).unwrap();
        let root = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let first = store.prepare(&key, None, root).unwrap();
        store.publish(first).unwrap();
        let mut folder = ProtectedStore {
            store: &mut store,
            key: &key,
            route: &[],
        };
        folder
            .change(Change::NewDirectory("Subfolder"), publish)
            .unwrap();
        let empty = folder
            .change(Change::NewFile("Report.docx"), publish)
            .unwrap()
            .unwrap();
        let mut content = &b"saved version"[..];
        let saved = folder
            .change(
                Change::Save {
                    path: "REPORT.DOCX",
                    expected: &empty,
                    length: content.len() as u64,
                    plaintext: &mut content,
                    last_write_time: None,
                },
                publish,
            )
            .unwrap()
            .unwrap();
        let saved_head = folder.head().unwrap();
        assert!(matches!(
            folder.change(
                Change::Delete {
                    path: "report.docx",
                    expected: &empty
                },
                publish
            ),
            Err(DocumentError::StaleVersion),
        ));
        assert!(matches!(
            folder.change(
                Change::Rename {
                    source: "Report.docx",
                    expected: &saved,
                    destination: r"Subfolder\Report.docx",
                    replace: false,
                },
                |_, _| Err(DocumentError::InvalidLocation),
            ),
            Err(DocumentError::InvalidLocation),
        ));
        assert_eq!(folder.head().unwrap(), saved_head);
        assert!(folder.entry("Report.docx").unwrap().is_some());
        assert!(folder.entry(r"Subfolder\Report.docx").unwrap().is_none());

        folder
            .change(
                Change::Rename {
                    source: "REPORT.DOCX",
                    expected: &saved,
                    destination: r"Subfolder\Report.docx",
                    replace: false,
                },
                publish,
            )
            .unwrap();
        let moved = folder.entry(r"subfolder\report.docx").unwrap().unwrap();
        assert!(moved.target == saved);
        let nested = folder.head().unwrap();
        folder
            .change(
                Change::Delete {
                    path: r"Subfolder\Report.docx",
                    expected: &moved.target,
                },
                publish,
            )
            .unwrap();
        assert!(folder.entries("Subfolder").unwrap().is_empty());
        assert!(folder.entry("Report.docx").unwrap().is_none());
        let retained = folder.store.head_at(&key, saved_head.sequence).unwrap();
        let entries = folder.store.read_directory(&key, retained.root).unwrap();
        let file = &entries[entry_index(&entries, "report.docx").unwrap().unwrap()];
        let mut bytes = Vec::new();
        folder.read(&file.target, &mut bytes).unwrap();
        assert_eq!(bytes, b"saved version");

        use vault_protocol::broker::protected_history::{COPY_FOLDER, WHOLE_FOLDER};
        let page = folder.file_history(WHOLE_FOLDER, None).unwrap();
        assert!(page.revisions.contains(&retained.sequence));
        assert!(page.saved_at.iter().all(Option::is_some));
        let listing = folder.history_contents("", retained.sequence, 0).unwrap();
        assert!(
            listing
                .entries
                .iter()
                .any(|item| item.name == "Report.docx" && item.missing)
        );
        let copy = folder
            .review_file_restore(COPY_FOLDER, page.current, retained.sequence)
            .unwrap();
        let replace = folder
            .review_file_restore(WHOLE_FOLDER, page.current, retained.sequence)
            .unwrap();
        assert_ne!(copy.digest(), replace.digest());
        assert!(folder.prepare_folder_recovery(&copy, || false).is_err());
        assert_eq!(folder.head().unwrap().sequence, page.current);
        let copied = folder
            .prepare_folder_recovery(&copy, || true)
            .unwrap()
            .publish()
            .unwrap();
        assert!(folder.prepare_folder_recovery(&replace, || true).is_err());
        let name = format!("Recovered {}", retained.sequence);
        let copied_file = folder
            .entry(&format!("{name}\\Report.docx"))
            .unwrap()
            .unwrap();
        let mut content = Vec::new();
        folder.read(&copied_file.target, &mut content).unwrap();
        assert_eq!(content, b"saved version");
        assert!(folder.entry("Report.docx").unwrap().is_none());
        let review = folder
            .review_file_restore(WHOLE_FOLDER, copied.sequence, retained.sequence)
            .unwrap();
        let restored = folder
            .prepare_folder_recovery(&review, || true)
            .unwrap()
            .publish()
            .unwrap();
        assert_eq!(restored.sequence, copied.sequence + 1);
        assert!(folder.entry("Report.docx").unwrap().is_some());
        assert_eq!(folder.store.head_at(&key, copied.sequence).unwrap(), copied);
        let child = folder.entry("Subfolder").unwrap().unwrap().target;
        folder
            .change(
                Change::Delete {
                    path: "Subfolder",
                    expected: &child,
                },
                publish,
            )
            .unwrap();
        let current = folder.head().unwrap();
        let review = folder
            .review_file_restore(r"Subfolder\Report.docx", current.sequence, nested.sequence)
            .unwrap();
        folder.restore_file(&review, || Ok(()), publish).unwrap();
        let recovered = folder.entry(r"Subfolder\Report.docx").unwrap().unwrap();
        let mut bytes = Vec::new();
        folder.read(&recovered.target, &mut bytes).unwrap();
        assert_eq!(bytes, b"saved version");
    }

    #[test]
    fn a_version_kept_after_cleanup_is_listed_and_restored() {
        use vault_core::storage::sqlite::{PruneGoal, PruneRule};
        use vault_protocol::broker::protected_history::WHOLE_FOLDER;

        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-kept-version-{:032x}.db",
            u128::from_le_bytes(new_id().unwrap()),
        )));
        let identity = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let mut store = Store::create(&scratch.0, identity).unwrap();
        let root = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let first = store.prepare(&key, None, root).unwrap();
        store.publish(first).unwrap();
        let mut folder = ProtectedStore {
            store: &mut store,
            key: &key,
            route: &[],
        };
        let path = r"Work\Report.docx";
        folder
            .change(Change::NewDirectory("Work"), publish)
            .unwrap();
        let mut target = folder
            .change(Change::NewFile(path), publish)
            .unwrap()
            .unwrap();
        for mut content in [&b"one"[..], b"two", b"three", b"four"] {
            target = folder
                .change(
                    Change::Save {
                        path,
                        expected: &target,
                        length: content.len() as u64,
                        plaintext: &mut content,
                        last_write_time: None,
                    },
                    publish,
                )
                .unwrap()
                .unwrap();
        }
        let before = folder.file_history(path, None).unwrap();
        let rule = PruneRule {
            keep_since: u64::MAX,
            keep_versions: 2,
        };
        let mut plan = folder.store.start_prune(&key, rule).unwrap().unwrap();
        let budget = std::time::Duration::from_secs(1);
        while !folder.store.advance_prune(&key, &mut plan, budget).unwrap() {}
        let everything = PruneGoal {
            object_bytes: u64::MAX,
            manifest_bytes: u64::MAX,
        };
        folder.store.finish_prune(&key, plan, everything).unwrap();
        while folder.store.drop_retired(budget).unwrap() {}

        // "three" and "two" remain, with their numbers and dates unchanged.
        let after = folder.file_history(path, None).unwrap();
        assert_eq!(after.revisions, before.revisions[..2]);
        assert_eq!(after.saved_at, before.saved_at[..2]);
        let two = after.revisions[1];
        assert!(
            folder
                .review_file_restore(WHOLE_FOLDER, after.current, two)
                .is_err()
        );
        assert!(
            folder
                .review_file_restore(path, after.current, before.revisions[2])
                .is_err()
        );
        let review = folder
            .review_file_restore(path, after.current, two)
            .unwrap();
        folder.restore_file(&review, || Ok(()), publish).unwrap();
        let restored = folder.entry(path).unwrap().unwrap().target;
        let mut bytes = Vec::new();
        folder.read(&restored, &mut bytes).unwrap();
        assert_eq!(bytes, b"two");
    }

    #[test]
    fn restores_only_the_reviewed_file_as_a_new_revision() {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-restore-protected-{:032x}.db",
            u128::from_le_bytes(new_id().unwrap()),
        )));
        let identity = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let mut store = Store::create(&scratch.0, identity).unwrap();
        let root = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let first = store.prepare(&key, None, root).unwrap();
        store.publish(first).unwrap();
        let mut folder = ProtectedStore {
            store: &mut store,
            key: &key,
            route: &[],
        };
        let empty = folder
            .change(Change::NewFile("Report.docx"), publish)
            .unwrap()
            .unwrap();
        let save = |folder: &mut ProtectedStore<'_>, expected: &Target, mut content: &[u8]| {
            folder
                .change(
                    Change::Save {
                        path: "Report.docx",
                        expected,
                        length: content.len() as u64,
                        plaintext: &mut content,
                        last_write_time: None,
                    },
                    publish,
                )
                .unwrap()
                .unwrap()
        };
        let first = save(&mut folder, &empty, b"retained");
        let retained = folder.head().unwrap();
        let replaced = save(&mut folder, &first, b"edited");
        let after_edit = folder.head().unwrap();
        let obsolete = folder
            .review_file_restore("report.docx", after_edit.sequence, retained.sequence)
            .unwrap();
        folder
            .change(Change::NewFile("Unrelated.txt"), publish)
            .unwrap();
        assert!(matches!(
            folder.restore_file(&obsolete, || Ok(()), publish),
            Err(DocumentError::StaleVersion)
        ));
        let latest = folder.head().unwrap();
        let history = folder.file_history("Report.docx", None).unwrap();
        assert_eq!(history.current, latest.sequence);
        assert!(history.revisions.contains(&retained.sequence));
        assert_eq!(history.saved_at.len(), history.revisions.len());
        assert!(history.saved_at.iter().all(Option::is_some));
        let review = folder
            .review_file_restore("report.docx", latest.sequence, retained.sequence)
            .unwrap();
        assert!(
            folder
                .restore_file(
                    &review,
                    || Err(std::io::ErrorKind::Interrupted.into()),
                    publish
                )
                .is_err()
        );
        assert_eq!(folder.head().unwrap(), latest);
        let restored_head = folder.restore_file(&review, || Ok(()), publish).unwrap();
        let restored = folder.entry("Report.docx").unwrap().unwrap().target;
        assert_eq!(restored_head.head.sequence, latest.sequence + 1);
        assert!(folder.entry("Unrelated.txt").unwrap().is_some());
        let Target::File { object: old_id, .. } = replaced else {
            panic!("expected file")
        };
        assert!(matches!(restored, Target::File { object, .. } if object == old_id));
        let mut bytes = Vec::new();
        folder.read(&restored, &mut bytes).unwrap();
        assert_eq!(bytes, b"retained");
        folder
            .change(
                Change::Rename {
                    source: "Report.docx",
                    expected: &restored,
                    destination: "Moved.docx",
                    replace: false,
                },
                publish,
            )
            .unwrap();
        let latest = folder.head().unwrap();
        let review = folder
            .review_file_restore("Report.docx", latest.sequence, retained.sequence)
            .unwrap();
        folder.restore_file(&review, || Ok(()), publish).unwrap();
        let recreated = folder.entry("Report.docx").unwrap().unwrap().target;
        assert!(matches!(recreated, Target::File { object, .. } if object != old_id));
        assert!(folder.entry("Moved.docx").unwrap().unwrap().target == restored);
        let mut bytes = Vec::new();
        folder.read(&recreated, &mut bytes).unwrap();
        assert_eq!(bytes, b"retained");
    }
}
