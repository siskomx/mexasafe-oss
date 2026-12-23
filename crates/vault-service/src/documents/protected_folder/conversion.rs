//! Seal the selected source tree before authorizing any plaintext removal.

use std::{collections::BTreeMap, io};

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{ManifestId, Target},
    sqlite::{self, Head, PreparedCommit, VersionWrite},
};
use vault_protocol::ResourceId;

use crate::documents::{
    DocumentError,
    migration::{Folder, FolderSource, Inventory, Item, SourceIdentity, StageError, stage_subtree},
    object_digest, stage_changed_route, walk_directories,
};

use super::{ProtectedStore, new_id};

#[derive(Debug)]
pub(crate) enum ConversionError<E> {
    Stage(StageError<E>),
    Store(DocumentError),
    Original(E),
    Cancelled,
    Mismatch,
}

impl<E> From<sqlite::Error> for ConversionError<E> {
    fn from(error: sqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

impl ProtectedStore<'_> {
    /// Conversion is explicitly authorized for one source path. A retry can
    /// retire a subset after an interrupted removal, but only if every
    /// remaining original still matches the published destination exactly.
    pub(crate) fn protect_in_place<S: FolderSource>(
        &mut self,
        source: &S,
        current: &dyn Fn() -> bool,
        publish: impl FnOnce(VersionWrite<'_>, PreparedCommit) -> Result<Head, DocumentError>,
        retire: impl FnOnce(&Inventory) -> Result<(), S::Error>,
    ) -> Result<(), ConversionError<S::Error>> {
        use ConversionError::{Cancelled, Original, Stage, Store};

        if !current() {
            return Err(Cancelled);
        }
        let inventory = source.rescan(current).map_err(Original)?;
        let write = self.store.begin_version_write()?;
        let current_head = write
            .head(self.key)?
            .ok_or(Store(DocumentError::MissingDocument))?;
        let (parents, root, entries) = walk_directories(current_head.root, self.route, |id| {
            write.read_directory(self.key, id)
        })
        .map_err(Store)?;
        let published = if entries.is_empty() && !inventory.root().entries.is_empty() {
            let mut ids = BTreeMap::new();
            allocate_resources(inventory.root(), &mut ids).map_err(Store)?;
            let staged = stage_subtree(
                &write,
                self.key,
                &inventory,
                inventory.fingerprint(),
                source,
                &ids,
                current,
            )
            .map_err(Stage)?;
            let entries = write.read_directory(self.key, staged.root)?;
            let root =
                stage_changed_route(&write, self.key, parents, root, &entries).map_err(Store)?;
            let commit = write.prepare(self.key, current_head, root)?;
            publish(write, commit).map_err(Store)?
        } else {
            drop(write);
            current_head
        };
        if !current() {
            return Err(Cancelled);
        }
        // Hold a store write lease over authenticated readback and removal.
        // The encrypted head was already durably committed before this lease.
        let lease = self.store.begin_version_write()?;
        if lease.head(self.key)? != Some(published) {
            return Err(ConversionError::Mismatch);
        }
        let (_, root, _) = walk_directories(published.root, self.route, |id| {
            lease.read_directory(self.key, id)
        })
        .map_err(Store)?;
        verify_originals(&lease, self.key, root, inventory.root(), current)?;
        let rescanned = source.rescan(current).map_err(Original)?;
        if rescanned.fingerprint() != inventory.fingerprint() {
            return Err(ConversionError::Mismatch);
        }
        if !current() {
            return Err(Cancelled);
        }
        let result = retire(&inventory).map_err(Original);
        drop(lease);
        result
    }
}

/// True when something else at the path had to be moved aside.
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn protect_windows_folder(
    authority: &crate::coordinator::Coordinator,
    launch: &crate::ipc::windows::LaunchIdentity,
    interactive: impl Fn() -> bool,
    folder: &mut crate::documents::folder::SessionFolder,
    path: &std::path::Path,
) -> Result<bool, ConversionError<crate::ipc::windows::ImportSourceError>> {
    use crate::{ipc::windows::ImportSourceError, windows_security::mark_for_deletion};

    let path = path.to_str().ok_or(ConversionError::Original(
        ImportSourceError::UnsupportedSource,
    ))?;
    let (target, mut store) = folder.mounted_store();
    let execution = launch.execution();
    let current = || {
        interactive()
            && authority
                .deliver_folder_metadata(execution, target, || ())
                .is_ok()
    };
    let source = launch
        .migration_source(path)
        .map_err(ConversionError::Original)?;
    // Once the vault holds the folder, whatever else is at its path came while
    // it was locked, or was changed after an interrupted removal. Neither may
    // keep the owner out.
    let held = !store
        .entries("")
        .map_err(ConversionError::Store)?
        .is_empty();
    let retiring = std::cell::Cell::new(false);
    let result = store.protect_in_place(
        &source,
        &current,
        |write, commit| {
            authority
                .deliver_folder_metadata(execution, target, || write.publish(commit))
                .map_err(DocumentError::Authority)?
                .map_err(DocumentError::Storage)
        },
        |inventory| {
            retiring.set(true);
            launch.retire_protected_originals(path, inventory, &current, |handle| {
                authority
                    .deliver_folder_metadata(execution, target, || mark_for_deletion(handle))
                    .map_err(|_| ImportSourceError::Cancelled)?
                    .map_err(ImportSourceError::Io)
            })
        },
    );
    match result {
        Err(error @ (ConversionError::Original(_) | ConversionError::Mismatch))
            if held && !retiring.get() && current() =>
        {
            launch
                .set_folder_aside(path)
                .map(|()| true)
                .map_err(|_| error)
        }
        result => result.map(|()| false),
    }
}

fn allocate_resources(
    folder: &Folder,
    ids: &mut BTreeMap<SourceIdentity, ResourceId>,
) -> Result<(), DocumentError> {
    for entry in &folder.entries {
        match &entry.item {
            Item::Folder(child) => allocate_resources(child, ids)?,
            Item::File { identity, .. } => {
                ids.insert(*identity, ResourceId(new_id()?));
            }
        }
    }
    Ok(())
}

fn verify_originals<E>(
    lease: &VersionWrite<'_>,
    key: &CollectionKey,
    directory: ManifestId,
    folder: &Folder,
    current: &dyn Fn() -> bool,
) -> Result<(), ConversionError<E>> {
    let entries = lease.read_directory(key, directory)?;
    for original in &folder.entries {
        if !current() {
            return Err(ConversionError::Cancelled);
        }
        let index = entries
            .binary_search_by(|entry| entry.name.as_str().cmp(original.name.as_str()))
            .map_err(|_| ConversionError::Mismatch)?;
        let target = &entries[index].target;
        match (&original.item, target) {
            (Item::Folder(child), Target::Directory(id)) => {
                verify_originals(lease, key, *id, child, current)?
            }
            (Item::File { length, sha256, .. }, Target::File { length: sealed, .. })
                if length == sealed =>
            {
                let digest = object_digest(
                    |sink| lease.read_object(key, target, sink),
                    || {
                        if current() {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::Interrupted.into())
                        }
                    },
                )?;
                if *sha256 != digest {
                    return Err(ConversionError::Mismatch);
                }
            }
            _ => return Err(ConversionError::Mismatch),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io::Cursor};

    use sha2::{Digest, Sha256};
    use vault_core::storage::{
        envelope::CollectionIdentity,
        manifest::{LastWriteTime, Name},
        sqlite::Store,
    };
    use vault_protocol::VaultId;

    use crate::documents::migration::{self, FileSource};

    use super::*;

    struct Source(&'static [(&'static str, &'static [u8], u8)]);

    impl FolderSource for Source {
        type Error = ();
        type Reader = Cursor<&'static [u8]>;

        fn open_file(&self, file: FileSource<'_>) -> Result<Self::Reader, Self::Error> {
            self.0
                .iter()
                .find(|(name, _, _)| *name == file.name.as_str())
                .map(|(_, bytes, _)| Cursor::new(*bytes))
                .ok_or(())
        }

        fn last_write_time(&self, _: &Self::Reader) -> Option<LastWriteTime> {
            LastWriteTime::from_ticks(133_800_000_000_000_007)
        }

        fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error> {
            if !current() {
                return Err(());
            }
            Inventory::new(Folder {
                identity: source_id(1),
                access_digest: None,
                entries: self
                    .0
                    .iter()
                    .map(|(name, bytes, id)| migration::Entry {
                        name: Name::new(name).unwrap(),
                        item: Item::File {
                            identity: source_id(*id),
                            access_digest: None,
                            length: bytes.len() as u64,
                            sha256: Sha256::digest(bytes).into(),
                        },
                    })
                    .collect(),
            })
            .map_err(|_| ())
        }
    }

    fn source_id(id: u8) -> SourceIdentity {
        SourceIdentity {
            volume: 1,
            file: [id; 16],
        }
    }

    #[test]
    fn originals_can_only_be_retired_after_publication_and_verified_readback() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let path = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-in-place-{:032x}.db",
            u128::from_be_bytes(new_id().unwrap()),
        )));
        let identity = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let mut store = Store::create(&path.0, identity).unwrap();
        let root = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let commit = store.prepare(&key, None, root).unwrap();
        let initial = store.publish(commit).unwrap();
        let mut folder = ProtectedStore {
            store: &mut store,
            key: &key,
            route: &[],
        };
        let source = Source(&[("a.txt", b"first", 2), ("b.txt", b"second", 3)]);
        let live = Cell::new(true);

        assert!(matches!(
            folder.protect_in_place(
                &source,
                &|| true,
                |_, _| Err(DocumentError::StaleVersion),
                |_| panic!("removal before durable publication")
            ),
            Err(ConversionError::Store(DocumentError::StaleVersion)),
        ));
        assert_eq!(folder.head().unwrap(), initial);

        assert!(matches!(
            folder.protect_in_place(
                &source,
                &|| live.get(),
                |transaction, commit| {
                    let head = transaction.publish(commit)?;
                    live.set(false);
                    Ok(head)
                },
                |_| panic!("removal after authority ended")
            ),
            Err(ConversionError::Cancelled),
        ));
        let published = folder.head().unwrap();
        assert_eq!(published.sequence, initial.sequence + 1);
        let changed = Source(&[("a.txt", b"other", 2)]);
        assert!(matches!(
            folder.protect_in_place(
                &changed,
                &|| true,
                |_, _| panic!("retry cannot overwrite the published contents"),
                |_| panic!("unverified source file removed")
            ),
            Err(ConversionError::Mismatch),
        ));

        let remaining = Source(&[("b.txt", b"second", 3)]);
        folder
            .protect_in_place(
                &remaining,
                &|| true,
                |_, _| panic!("matching retry does not create another revision"),
                |inventory| {
                    assert_eq!(inventory.file_count(), 1);
                    let persisted = Store::open(&path.0, identity).unwrap();
                    assert_eq!(persisted.head(&key).unwrap(), Some(published));
                    let entries = persisted.read_directory(&key, published.root).unwrap();
                    let mut contents = Vec::new();
                    persisted
                        .read_object(&key, &entries[1].target, &mut contents)
                        .unwrap();
                    assert_eq!(contents, b"second");
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(folder.head().unwrap(), published);

        // Returned files get their dates back, and the handover is recognized
        // later even when the user has changed them.
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            use crate::{
                documents::protected_folder::stop::{EncryptedStopStage, bind_stop_destination},
                ipc::windows::service_user_sid,
            };
            use std::os::windows::fs::MetadataExt;

            let owner = service_user_sid().unwrap();
            let user = "S-1-5-21-31-32-33-2001";
            let base = path.0.with_extension("return");
            std::fs::create_dir(&base).unwrap();
            let returned = base.join("Returned");
            let tree = folder.review_stop_tree().unwrap();
            let mut stage = EncryptedStopStage::create(base.join("stage"), owner).unwrap();
            stage.stage_tree(&folder, tree, || Ok(())).unwrap();
            let destination = bind_stop_destination(&returned).unwrap();
            stage.publish(&destination, &returned).unwrap();
            stage.make_plaintext(&folder, tree, || Ok(())).unwrap();
            let file = returned.join("a.txt");
            assert_eq!(std::fs::read(&file).unwrap(), b"first");
            assert_eq!(
                std::fs::metadata(&file).unwrap().last_write_time(),
                133_800_000_000_000_007
            );
            assert!(!stage.owner_granted(user).unwrap());
            stage.grant_owner(&folder, tree, user, || Ok(())).unwrap();
            std::fs::write(&file, b"edited").unwrap();
            assert!(stage.make_plaintext(&folder, tree, || Ok(())).is_err());
            assert!(stage.owner_granted(user).unwrap());
            drop((stage, destination));
            std::fs::remove_dir_all(base).unwrap();
        }
    }
}
