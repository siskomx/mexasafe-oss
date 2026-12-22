use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
};

use vault_core::storage::{
    envelope::{self, CollectionKey},
    manifest::{self, LastWriteTime, ManifestId, Name, Target},
    object::VersionId,
    sqlite::{self, Store, VersionWrite},
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger,
    coordinator,
    documents::{fresh_id, object_digest},
};

use super::{
    Folder, Inventory, Item, Preflight, PreflightError, SourceIdentity, resume::verify_staged,
};

#[derive(Clone, Copy)]
pub struct SourceDirectory<'a> {
    pub name: &'a Name,
    pub identity: SourceIdentity,
    pub access_digest: Option<[u8; 32]>,
}

pub struct FileSource<'a> {
    pub root: SourceIdentity,
    pub root_access_digest: Option<[u8; 32]>,
    pub directories: &'a [SourceDirectory<'a>],
    pub name: &'a Name,
    pub identity: SourceIdentity,
    pub access_digest: Option<[u8; 32]>,
    pub length: u64,
}

/// A trusted adapter must verify the expected identities before returning
/// a read-only source handle. A rescan checks the whole selected tree.
pub trait FolderSource {
    type Error;
    type Reader: Read;

    fn open_file(&self, file: FileSource<'_>) -> Result<Self::Reader, Self::Error>;
    fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error>;

    /// When the user last changed an opened file, if the source records it.
    fn last_write_time(&self, _: &Self::Reader) -> Option<LastWriteTime> {
        None
    }
}

#[derive(Debug)]
pub enum StageError<E> {
    InvalidBinding,
    Authority(coordinator::Error),
    Ledger(ledger::Error),
    Envelope(envelope::Error),
    InventoryMismatch,
    ResourceMapping,
    ExistingCollection,
    Cancelled,
    Source(E),
    Storage(sqlite::Error),
    Name(manifest::Error),
    Entropy(getrandom::Error),
    ContentMismatch,
    Preflight(PreflightError),
}

/// Stage verified encrypted objects and manifests in a new collection.
/// Caller authority must be established before staging.
/// The returned root is unpublished, and failures may leave encrypted staging.
pub fn stage_folder<S: FolderSource>(
    store: &mut Store,
    key: &CollectionKey,
    inventory: &Inventory,
    approved: [u8; 32],
    source: &S,
    preflight: &Preflight<'_>,
    current: impl Fn() -> bool,
) -> Result<ManifestId, StageError<S::Error>> {
    stage_mapped_folder(
        store,
        key,
        inventory,
        source,
        preflight,
        current,
        StagingPlan {
            approved,
            resources: &BTreeMap::new(),
            file_verified: &|| {},
            checkpoint: None,
        },
    )
}

/// Stage a selected tree inside the caller's existing version transaction.
/// A failure requires dropping the transaction. Success does not publish it.
pub struct StagedSubtree {
    pub root: ManifestId,
    pub files: Vec<StagedSubtreeFile>,
}

pub struct StagedSubtreeFile {
    pub resource: ResourceId,
    pub version: VersionId,
    pub directories: Vec<[u8; 16]>,
    pub name: Name,
}

pub fn stage_subtree<S: FolderSource>(
    write: &VersionWrite<'_>,
    key: &CollectionKey,
    inventory: &Inventory,
    approved: [u8; 32],
    source: &S,
    resources: &BTreeMap<SourceIdentity, ResourceId>,
    current: &dyn Fn() -> bool,
) -> Result<StagedSubtree, StageError<S::Error>> {
    if approved != inventory.fingerprint() {
        return Err(StageError::InventoryMismatch);
    }
    if resources.len() != inventory.file_count() as usize
        || resources.values().any(|resource| resource.0 == [0; 16])
        || resources.values().collect::<BTreeSet<_>>().len() != resources.len()
    {
        return Err(StageError::ResourceMapping);
    }
    let mut subtree = SubtreeWrite {
        write,
        key,
        inventory_root: inventory.root(),
        source,
        resources,
        current,
        staged_files: Vec::with_capacity(resources.len()),
    };
    let root = subtree.stage_directory(inventory.root(), &mut Vec::new(), &mut Vec::new())?;
    let scanned = source.rescan(current).map_err(StageError::Source)?;
    if scanned.fingerprint() != approved {
        return Err(StageError::InventoryMismatch);
    }
    if !current() {
        return Err(StageError::Cancelled);
    }
    Ok(StagedSubtree {
        root,
        files: subtree.staged_files,
    })
}

struct SubtreeWrite<'a, 'store, S> {
    write: &'a VersionWrite<'store>,
    key: &'a CollectionKey,
    inventory_root: &'a Folder,
    source: &'a S,
    resources: &'a BTreeMap<SourceIdentity, ResourceId>,
    current: &'a dyn Fn() -> bool,
    staged_files: Vec<StagedSubtreeFile>,
}

impl<S: FolderSource> SubtreeWrite<'_, '_, S> {
    fn stage_directory<'a>(
        &mut self,
        folder: &'a Folder,
        directories: &mut Vec<SourceDirectory<'a>>,
        manifest_route: &mut Vec<[u8; 16]>,
    ) -> Result<ManifestId, StageError<S::Error>> {
        let id = ManifestId {
            directory: fresh_id().map_err(StageError::Entropy)?,
            revision: fresh_id().map_err(StageError::Entropy)?,
        };
        manifest_route.push(id.directory);
        let mut entries = Vec::with_capacity(folder.entries.len());
        for entry in &folder.entries {
            if !(self.current)() {
                return Err(StageError::Cancelled);
            }
            let target = match &entry.item {
                Item::Folder(child) => {
                    directories.push(SourceDirectory {
                        name: &entry.name,
                        identity: child.identity,
                        access_digest: child.access_digest,
                    });
                    let child = self.stage_directory(child, directories, manifest_route);
                    directories.pop();
                    Target::Directory(child?)
                }
                Item::File {
                    identity,
                    access_digest,
                    length,
                    sha256,
                } => {
                    let resource = *self
                        .resources
                        .get(identity)
                        .ok_or(StageError::ResourceMapping)?;
                    let reader = self
                        .source
                        .open_file(FileSource {
                            root: self.inventory_root.identity,
                            root_access_digest: self.inventory_root.access_digest,
                            directories,
                            name: &entry.name,
                            identity: *identity,
                            access_digest: *access_digest,
                            length: *length,
                        })
                        .map_err(StageError::Source)?;
                    let modified = self.source.last_write_time(&reader);
                    let mut target = stage_verified_object(
                        self.write,
                        self.key,
                        resource,
                        *length,
                        reader,
                        *sha256,
                        self.current,
                    )?;
                    let Target::File {
                        version,
                        ref mut last_write_time,
                        ..
                    } = target
                    else {
                        return Err(StageError::InvalidBinding);
                    };
                    *last_write_time = modified;
                    self.staged_files.push(StagedSubtreeFile {
                        resource,
                        version,
                        directories: manifest_route.clone(),
                        name: Name::new(entry.name.as_str()).map_err(StageError::Name)?,
                    });
                    target
                }
            };
            let name = Name::new(entry.name.as_str()).map_err(StageError::Name)?;
            entries.push(manifest::Entry { name, target });
        }
        if !(self.current)() {
            return Err(StageError::Cancelled);
        }
        manifest_route.pop();
        self.write
            .stage_directory(self.key, id, &entries)
            .map_err(StageError::Storage)?;
        Ok(id)
    }
}

fn stage_verified_object<E>(
    write: &VersionWrite<'_>,
    key: &CollectionKey,
    resource: ResourceId,
    length: u64,
    reader: impl Read,
    expected: [u8; 32],
    current: &dyn Fn() -> bool,
) -> Result<Target, StageError<E>> {
    let version = VersionId(fresh_id().map_err(StageError::Entropy)?);
    let target = write
        .stage_object(
            key,
            resource,
            version,
            length,
            AuthorizedRead { reader, current },
        )
        .map_err(StageError::Storage)?;
    verify_file_digest(
        |output| write.read_object(key, &target, output),
        expected,
        current,
    )?;
    Ok(target)
}

pub(super) struct StagingPlan<'a> {
    pub approved: [u8; 32],
    pub resources: &'a BTreeMap<SourceIdentity, ResourceId>,
    pub file_verified: &'a dyn Fn(),
    pub checkpoint: Option<[u8; 32]>,
}

#[derive(Default)]
pub(super) struct CompletedStage {
    pub directories: BTreeSet<SourceIdentity>,
    pub files: BTreeMap<SourceIdentity, Target>,
}

pub(super) fn stage_mapped_folder<S: FolderSource>(
    store: &mut Store,
    key: &CollectionKey,
    inventory: &Inventory,
    source: &S,
    preflight: &Preflight<'_>,
    current: impl Fn() -> bool,
    plan: StagingPlan<'_>,
) -> Result<ManifestId, StageError<S::Error>> {
    if !inventory.matches_fingerprint(plan.approved) {
        return Err(StageError::InventoryMismatch);
    }
    if !current() {
        return Err(StageError::Cancelled);
    }
    if store.head(key).map_err(StageError::Storage)?.is_some() {
        return Err(StageError::ExistingCollection);
    }
    preflight
        .verify_recovery(key)
        .map_err(StageError::Preflight)?;
    let mut staging = Staging {
        store,
        key,
        source,
        current: &current,
        root: inventory.root(),
        plan,
        complete: CompletedStage::default(),
    };
    if staging.plan.checkpoint.is_some() {
        staging.find_completed(inventory.root())?;
    }
    preflight
        .check_remaining(
            staging.store,
            inventory,
            staging.plan.checkpoint.map(|_| &staging.complete),
        )
        .map_err(StageError::Preflight)?;
    let root = staging.stage_directory(inventory.root(), &mut Vec::new())?;
    let scanned = source.rescan(&current).map_err(StageError::Source)?;
    if scanned.fingerprint() != inventory.fingerprint() {
        return Err(StageError::InventoryMismatch);
    }
    if !current() {
        return Err(StageError::Cancelled);
    }
    Ok(root)
}

struct Staging<'a, S> {
    store: &'a mut Store,
    key: &'a CollectionKey,
    source: &'a S,
    current: &'a dyn Fn() -> bool,
    root: &'a Folder,
    plan: StagingPlan<'a>,
    complete: CompletedStage,
}

impl<S: FolderSource> Staging<'_, S> {
    fn checkpoint_id(
        &self,
        identity: SourceIdentity,
    ) -> Result<Option<ManifestId>, StageError<S::Error>> {
        self.plan
            .checkpoint
            .map(|inventory| {
                self.key
                    .folder_stage_id(inventory, identity.volume, identity.file)
                    .map_err(StageError::Envelope)
            })
            .transpose()
    }

    fn file_checkpoint_id(
        &self,
        identity: SourceIdentity,
    ) -> Result<Option<ManifestId>, StageError<S::Error>> {
        self.plan
            .checkpoint
            .map(|inventory| {
                self.key
                    .migration_file_stage_id(inventory, identity.volume, identity.file)
                    .map_err(StageError::Envelope)
            })
            .transpose()
    }

    fn find_completed(&mut self, folder: &Folder) -> Result<(), StageError<S::Error>> {
        if !(self.current)() {
            return Err(StageError::Cancelled);
        }
        let id = self
            .checkpoint_id(folder.identity)?
            .ok_or(StageError::InvalidBinding)?;
        match self.store.read_directory(self.key, id) {
            Ok(_) => {
                verify_staged(
                    self.store,
                    self.key,
                    id,
                    folder,
                    self.current,
                    self.plan.resources,
                    self.plan.file_verified,
                )?;
                self.complete.directories.insert(folder.identity);
            }
            Err(sqlite::Error::MissingDependency) => {
                for entry in &folder.entries {
                    if !(self.current)() {
                        return Err(StageError::Cancelled);
                    }
                    match &entry.item {
                        Item::Folder(child) => self.find_completed(child)?,
                        Item::File {
                            identity,
                            length,
                            sha256,
                            ..
                        } => self.find_completed_file(*identity, &entry.name, *length, *sha256)?,
                    }
                }
            }
            Err(error) => return Err(StageError::Storage(error)),
        }
        Ok(())
    }

    fn find_completed_file(
        &mut self,
        identity: SourceIdentity,
        name: &Name,
        length: u64,
        expected: [u8; 32],
    ) -> Result<(), StageError<S::Error>> {
        let slot = self
            .file_checkpoint_id(identity)?
            .ok_or(StageError::InvalidBinding)?;
        let entries = match self.store.read_directory(self.key, slot) {
            Ok(entries) => entries,
            Err(sqlite::Error::MissingDependency) => return Ok(()),
            Err(error) => return Err(StageError::Storage(error)),
        };
        let [entry]: [manifest::Entry; 1] = entries
            .try_into()
            .map_err(|_| StageError::ContentMismatch)?;
        if entry.name != *name
            || !matches!(&entry.target, Target::File { length: stored, object, .. }
            if *stored == length && self.plan.resources.get(&identity).is_none_or(|resource| resource == object))
        {
            return Err(StageError::ContentMismatch);
        }
        verify_file_digest(
            |output| self.store.read_object(self.key, &entry.target, output),
            expected,
            self.current,
        )?;
        self.complete.files.insert(identity, entry.target);
        (self.plan.file_verified)();
        Ok(())
    }

    fn stage_directory<'a>(
        &mut self,
        folder: &'a Folder,
        directories: &mut Vec<SourceDirectory<'a>>,
    ) -> Result<ManifestId, StageError<S::Error>> {
        let checkpoint = self.checkpoint_id(folder.identity)?;
        if self.complete.directories.contains(&folder.identity) {
            return checkpoint.ok_or(StageError::InvalidBinding);
        }
        let mut manifest = Vec::with_capacity(folder.entries.len());
        for entry in &folder.entries {
            if !(self.current)() {
                return Err(StageError::Cancelled);
            }
            let target = match &entry.item {
                Item::Folder(child) => {
                    directories.push(SourceDirectory {
                        name: &entry.name,
                        identity: child.identity,
                        access_digest: child.access_digest,
                    });
                    let staged = self.stage_directory(child, directories);
                    directories.pop();
                    Target::Directory(staged?)
                }
                Item::File {
                    identity,
                    access_digest,
                    length,
                    sha256,
                } => {
                    let input = FileSource {
                        root: self.root.identity,
                        root_access_digest: self.root.access_digest,
                        directories,
                        name: &entry.name,
                        identity: *identity,
                        access_digest: *access_digest,
                        length: *length,
                    };
                    self.stage_file(input, *sha256)?
                }
            };
            let name = Name::new(entry.name.as_str()).map_err(StageError::Name)?;
            manifest.push(manifest::Entry { name, target });
        }
        if !(self.current)() {
            return Err(StageError::Cancelled);
        }
        let id = match checkpoint {
            Some(id) => id,
            None => ManifestId {
                directory: fresh_id().map_err(StageError::Entropy)?,
                revision: fresh_id().map_err(StageError::Entropy)?,
            },
        };
        self.store
            .stage_directory(self.key, id, &manifest)
            .map_err(StageError::Storage)?;
        if self
            .store
            .read_directory(self.key, id)
            .map_err(StageError::Storage)?
            != manifest
        {
            return Err(StageError::ContentMismatch);
        }
        Ok(id)
    }

    fn stage_file(
        &mut self,
        input: FileSource<'_>,
        expected: [u8; 32],
    ) -> Result<Target, StageError<S::Error>> {
        if let Some(target) = self.complete.files.remove(&input.identity) {
            return Ok(target);
        }
        let slot = self.file_checkpoint_id(input.identity)?;
        let name = Name::new(input.name.as_str()).map_err(StageError::Name)?;
        let length = input.length;
        let object = match self.plan.resources.get(&input.identity) {
            Some(&resource) => resource,
            None => ResourceId(fresh_id().map_err(StageError::Entropy)?),
        };
        let reader = self.source.open_file(input).map_err(StageError::Source)?;
        let write = self
            .store
            .begin_version_write()
            .map_err(StageError::Storage)?;
        let target = stage_verified_object(
            &write,
            self.key,
            object,
            length,
            reader,
            expected,
            self.current,
        )?;
        let target = if let Some(slot) = slot {
            let entry = manifest::Entry { name, target };
            write
                .stage_directory(self.key, slot, std::slice::from_ref(&entry))
                .map_err(StageError::Storage)?;
            entry.target
        } else {
            target
        };
        if !(self.current)() {
            return Err(StageError::Cancelled);
        }
        write
            .commit_initial_staging(self.key)
            .map_err(StageError::Storage)?;
        (self.plan.file_verified)();
        Ok(target)
    }
}

pub(super) fn verify_file_digest<E>(
    read: impl FnOnce(&mut dyn Write) -> Result<(), sqlite::Error>,
    expected: [u8; 32],
    current: &dyn Fn() -> bool,
) -> Result<(), StageError<E>> {
    let cancelled = Cell::new(false);
    let digest = object_digest(read, || {
        if current() {
            Ok(())
        } else {
            cancelled.set(true);
            Err(io::ErrorKind::PermissionDenied.into())
        }
    });
    if cancelled.get() {
        return Err(StageError::Cancelled);
    }
    if digest.map_err(StageError::Storage)? != expected {
        return Err(StageError::ContentMismatch);
    }
    Ok(())
}

struct AuthorizedRead<'a, R> {
    reader: R,
    current: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for AuthorizedRead<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !(self.current)() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.reader.read(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    use sha2::{Digest, Sha256};
    use vault_core::{
        policy::PrincipalId,
        storage::{
            envelope::{
                CollectionIdentity, RecipientIdentity, RecipientKind, recovery::PackageKey,
            },
            sqlite::{QuotaKind, QuotaLimits, ROOT_COMMIT_BYTES},
        },
    };
    use vault_protocol::VaultId;

    use crate::{auth::ledger::CollectionRecoveryRecord, documents::migration::Entry};

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct SyntheticSource {
        bytes: &'static [u8],
        changed_after_staging: bool,
        file_access_after_staging: u8,
    }

    impl FolderSource for SyntheticSource {
        type Error = ();
        type Reader = &'static [u8];

        fn open_file(&self, file: FileSource<'_>) -> Result<Self::Reader, Self::Error> {
            let [folder] = file.directories else {
                return Err(());
            };
            assert!(file.root == id(1) && folder.identity == id(2) && file.identity == id(3));
            assert_eq!(folder.name.as_str(), "folder");
            assert_eq!(file.name.as_str(), "note.txt");
            assert_eq!(file.root_access_digest, Some([1; 32]));
            assert_eq!(folder.access_digest, Some([2; 32]));
            assert_eq!(file.access_digest, Some([3; 32]));
            Ok(self.bytes)
        }

        fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error> {
            assert!(current());
            let bytes = if self.changed_after_staging {
                b"else"
            } else {
                self.bytes
            };
            Ok(inventory(bytes, self.file_access_after_staging))
        }
    }

    fn id(number: u8) -> SourceIdentity {
        SourceIdentity {
            volume: 1,
            file: [number; 16],
        }
    }

    fn inventory(content: &[u8], file_access: u8) -> Inventory {
        Inventory::new(Folder {
            identity: id(1),
            access_digest: Some([1; 32]),
            entries: vec![Entry {
                name: Name::new("folder").unwrap(),
                item: Item::Folder(Folder {
                    identity: id(2),
                    access_digest: Some([2; 32]),
                    entries: vec![Entry {
                        name: Name::new("note.txt").unwrap(),
                        item: Item::File {
                            identity: id(3),
                            access_digest: Some([file_access; 32]),
                            length: content.len() as u64,
                            sha256: Sha256::digest(content).into(),
                        },
                    }],
                }),
            }],
        })
        .unwrap()
    }

    #[test]
    fn subtree_stays_private_until_the_existing_root_is_published() {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-subtree-{:032x}",
            u128::from_le_bytes(fresh_id().unwrap())
        )));
        fs::create_dir(&scratch.0).unwrap();
        let scope = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(scope).unwrap();
        let mut store = Store::create(&scratch.0.join("vault.db"), scope).unwrap();
        let initial = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, initial, &[]).unwrap();
        let prepared = store.prepare(&key, None, initial).unwrap();
        let base = store.publish(prepared).unwrap();
        let usage = store.quota_usage().unwrap();
        let resource = ResourceId([6; 16]);
        let resources = BTreeMap::from([(id(3), resource)]);
        let reviewed = inventory(b"note", 3);
        let mut source = SyntheticSource {
            bytes: b"note",
            changed_after_staging: true,
            file_access_after_staging: 3,
        };
        let write = store.begin_version_write().unwrap();
        assert!(matches!(
            stage_subtree(
                &write,
                &key,
                &reviewed,
                reviewed.fingerprint(),
                &source,
                &resources,
                &|| true
            ),
            Err(StageError::InventoryMismatch)
        ));
        drop(write);
        assert_eq!(store.head(&key).unwrap(), Some(base));
        assert_eq!(store.quota_usage().unwrap(), usage);

        source.changed_after_staging = false;
        let write = store.begin_version_write().unwrap();
        let subtree = stage_subtree(
            &write,
            &key,
            &reviewed,
            reviewed.fingerprint(),
            &source,
            &resources,
            &|| true,
        )
        .unwrap();
        assert_eq!(write.head(&key).unwrap(), Some(base));
        let next = ManifestId {
            revision: [7; 16],
            ..initial
        };
        write
            .stage_directory(
                &key,
                next,
                &[manifest::Entry {
                    name: Name::new("selected folder").unwrap(),
                    target: Target::Directory(subtree.root),
                }],
            )
            .unwrap();
        let prepared = write.prepare(&key, base, next).unwrap();
        let saved = write.publish(prepared).unwrap();
        assert_eq!(store.previous_head(&key, saved).unwrap(), Some(base));
        let entries = store.read_directory(&key, subtree.root).unwrap();
        let Target::Directory(nested) = entries[0].target else {
            panic!("Expected nested folder");
        };
        let files = store.read_directory(&key, nested).unwrap();
        assert_eq!(
            subtree.files[0].directories,
            [subtree.root.directory, nested.directory]
        );
        assert_eq!(files[0].name.as_str(), "note.txt");
        assert!(matches!(files[0].target, Target::File { object, .. } if object == resource));
        let mut bytes = Vec::new();
        store
            .read_object(&key, &files[0].target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"note");
    }

    struct RecheckOnly<'a>(&'a SyntheticSource);
    impl FolderSource for RecheckOnly<'_> {
        type Error = ();
        type Reader = &'static [u8];

        fn open_file(&self, _: FileSource<'_>) -> Result<Self::Reader, Self::Error> {
            Err(())
        }

        fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error> {
            self.0.rescan(current)
        }
    }

    #[test]
    #[ignore = "child process for the encrypted staging interruption test"]
    fn stop_after_encrypted_file_commit() {
        if std::env::var_os("MEXASAFE_STAGE_CHILD").is_some() {
            interrupted_stage(
                io::stdin().lock(),
                &std::env::current_dir().unwrap(),
                false,
                || {
                    // Exit without running Rust destructors or closing the store.
                    std::process::exit(85)
                },
            );
        }
    }

    // A disposable guest only. The operator controls Windows restart outside
    // the process. This fixture cannot restart the machine or touch a vault.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires two boots of a disposable Windows Sandbox"]
    fn sandbox_stage_across_restart() {
        assert!(std::path::Path::new(r"C:\Users\WDAGUtilityAccount").is_dir());
        let phase = std::env::var("MEXASAFE_SANDBOX_STAGE").unwrap();
        let dir = PathBuf::from(r"C:\MexasafeStageRestart");
        let material = dir.join("synthetic.bin");
        match phase.as_str() {
            "prepare" => {
                fs::create_dir(&dir).unwrap();
                let (collection, recipient) = stage_identities();
                let offline = PackageKey::generate().unwrap();
                let sealed = offline.create(recipient).unwrap();
                let package = offline.unlock(recipient, &sealed).unwrap();
                let key = CollectionKey::generate(collection).unwrap();
                let envelope = package.recipient_key().wrap_collection(&key).unwrap();
                let mut output = fs::File::create_new(&material).unwrap();
                output
                    .write_all(offline.material_for_offline_custody())
                    .unwrap();
                output.write_all(&sealed).unwrap();
                output.write_all(&envelope).unwrap();
                output.sync_all().unwrap();
                drop(output);
                interrupted_stage(fs::File::open(material).unwrap(), &dir, false, || {
                    let mut marker = fs::File::create_new(dir.join("committed")).unwrap();
                    writeln!(marker, "{}", std::process::id()).unwrap();
                    marker.sync_all().unwrap();
                    std::thread::sleep(std::time::Duration::from_secs(120));
                    panic!("restart window expired");
                });
            }
            "resume" => {
                assert!(dir.join("committed").is_file());
                interrupted_stage(fs::File::open(material).unwrap(), &dir, true, || {});
            }
            _ => panic!("expected prepare or resume in a disposable guest"),
        }
    }

    fn stage_identities() -> (CollectionIdentity, RecipientIdentity) {
        let collection = CollectionIdentity {
            vault: VaultId([4; 16]),
            collection: [5; 16],
            key_id: [6; 16],
        };
        let recipient = RecipientIdentity {
            vault: collection.vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([7; 16]),
            record_id: [8; 16],
            key_id: [9; 16],
        };
        (collection, recipient)
    }

    fn interrupted_stage(
        mut input: impl Read,
        dir: &std::path::Path,
        resume: bool,
        verified: impl Fn(),
    ) {
        use vault_core::storage::envelope::{ENVELOPE_BYTES, recovery::PACKAGE_BYTES};
        let (collection, recipient) = stage_identities();
        let mut unlock = zeroize::Zeroizing::new([0u8; 32]);
        let mut sealed = [0; PACKAGE_BYTES];
        let mut envelope = [0; ENVELOPE_BYTES];
        input.read_exact(&mut unlock[..]).unwrap();
        input.read_exact(&mut sealed).unwrap();
        input.read_exact(&mut envelope).unwrap();
        let package = PackageKey::from_offline_material(unlock)
            .unlock(recipient, &sealed)
            .unwrap();
        let key = package
            .recipient_key()
            .unwrap_collection(collection, &envelope)
            .unwrap();
        let inventory = inventory(b"safe", 3);
        let source = SyntheticSource {
            bytes: b"safe",
            changed_after_staging: false,
            file_access_after_staging: 3,
        };
        let preflight = Preflight {
            recovery: CollectionRecoveryRecord {
                recipient,
                envelope,
            },
            package: &package,
            available_space: &|_| Ok(u64::MAX),
            reserve_bytes: 4096,
        };
        let approved = inventory.fingerprint();
        let path = dir.join("abrupt.db");
        let plan = StagingPlan {
            approved,
            resources: &BTreeMap::new(),
            file_verified: &verified,
            checkpoint: Some(approved),
        };
        if !resume {
            let mut store = Store::create(&path, collection).unwrap();
            stage_mapped_folder(
                &mut store,
                &key,
                &inventory,
                &source,
                &preflight,
                || true,
                plan,
            )
            .unwrap();
            panic!("no encrypted file was committed");
        }

        let mut store = Store::open(&path, collection).unwrap();
        assert!(store.head(&key).unwrap().is_none());
        let before = store.quota_usage().unwrap().objects.used;
        assert!(before > 0);
        let expected = key
            .folder_stage_id(approved, id(1).volume, id(1).file)
            .unwrap();
        assert!(matches!(
            store.read_directory(&key, expected),
            Err(sqlite::Error::MissingDependency)
        ));
        let root = stage_mapped_folder(
            &mut store,
            &key,
            &inventory,
            &RecheckOnly(&source),
            &preflight,
            || true,
            plan,
        )
        .unwrap();
        assert_eq!(root, expected);
        assert_eq!(store.quota_usage().unwrap().objects.used, before);
        let entries = store.read_directory(&key, root).unwrap();
        let Target::Directory(folder) = entries[0].target else {
            panic!("missing staged folder")
        };
        let files = store.read_directory(&key, folder).unwrap();
        let mut bytes = Vec::new();
        store
            .read_object(&key, &files[0].target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, source.bytes);
        assert!(store.head(&key).unwrap().is_none());
    }

    #[test]
    fn staged_folder_verifies_content_and_rescan_before_returning_an_unpublished_root() {
        let path = std::env::temp_dir().join(format!(
            "mexasafe-folder-stage-{:032x}",
            u128::from_le_bytes(fresh_id().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let collection = CollectionIdentity {
            vault: VaultId([4; 16]),
            collection: [5; 16],
            key_id: [6; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut store = Store::create(&scratch.0.join("folder.db"), collection).unwrap();
        let inventory = inventory(b"safe", 3);
        let approved = inventory.fingerprint();
        let source = SyntheticSource {
            bytes: b"safe",
            changed_after_staging: false,
            file_access_after_staging: 3,
        };
        let recipient = RecipientIdentity {
            vault: collection.vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([7; 16]),
            record_id: [8; 16],
            key_id: [9; 16],
        };
        let offline = PackageKey::generate().unwrap();
        let sealed = offline.create(recipient).unwrap();
        let package = offline.unlock(recipient, &sealed).unwrap();
        let preflight = Preflight {
            recovery: CollectionRecoveryRecord {
                recipient,
                envelope: package.recipient_key().wrap_collection(&key).unwrap(),
            },
            package: &package,
            available_space: &|_| Ok(u64::MAX),
            reserve_bytes: 4096,
        };
        let wrong_key = CollectionKey::generate(collection).unwrap();
        let wrong_recovery = Preflight {
            recovery: CollectionRecoveryRecord {
                recipient,
                envelope: package.recipient_key().wrap_collection(&wrong_key).unwrap(),
            },
            ..preflight
        };
        let full_volume = Preflight {
            available_space: &|_| Ok(4096),
            ..preflight
        };
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &source,
                &wrong_recovery,
                || true
            ),
            Err(StageError::Preflight(PreflightError::RecoveryVerification(
                _
            )))
        ));
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &source,
                &full_volume,
                || true
            ),
            Err(StageError::Preflight(
                PreflightError::InsufficientSpace { .. }
            ))
        ));
        assert_eq!(store.quota_usage().unwrap().objects.used, 0);
        assert_eq!(store.quota_usage().unwrap().manifests.used, 0);
        let mut reserved = Store::create_with_limits(
            &scratch.0.join("reserved.db"),
            collection,
            QuotaLimits {
                commit_bytes: ROOT_COMMIT_BYTES - 1,
                ..QuotaLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            stage_folder(
                &mut reserved,
                &key,
                &inventory,
                approved,
                &source,
                &preflight,
                || true
            ),
            Err(StageError::Preflight(PreflightError::Storage(
                sqlite::Error::QuotaExceeded(QuotaKind::Commit)
            )))
        ));
        assert_eq!(reserved.quota_usage().unwrap().objects.used, 0);
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                [0; 32],
                &source,
                &preflight,
                || true
            ),
            Err(StageError::InventoryMismatch)
        ));
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &source,
                &preflight,
                || false
            ),
            Err(StageError::Cancelled)
        ));
        let changed = SyntheticSource {
            bytes: b"else",
            ..source
        };
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &changed,
                &preflight,
                || true
            ),
            Err(StageError::ContentMismatch)
        ));
        let changed = SyntheticSource {
            changed_after_staging: true,
            ..source
        };
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &changed,
                &preflight,
                || true
            ),
            Err(StageError::InventoryMismatch)
        ));
        assert!(store.head(&key).unwrap().is_none());

        let changed_access = SyntheticSource {
            file_access_after_staging: 4,
            ..source
        };
        assert!(matches!(
            stage_folder(
                &mut store,
                &key,
                &inventory,
                approved,
                &changed_access,
                &preflight,
                || true
            ),
            Err(StageError::InventoryMismatch)
        ));
        assert!(store.head(&key).unwrap().is_none());

        let root = stage_folder(
            &mut store,
            &key,
            &inventory,
            approved,
            &source,
            &preflight,
            || true,
        )
        .unwrap();
        assert!(store.head(&key).unwrap().is_none());
        let entries = store.read_directory(&key, root).unwrap();
        let Target::Directory(child) = entries[0].target else {
            panic!("expected staged directory");
        };
        let entries = store.read_directory(&key, child).unwrap();
        let mut bytes = Vec::new();
        store
            .read_object(&key, &entries[0].target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"safe");

        let checkpoint_path = scratch.0.join("resume.db");
        let mut store = Store::create(&checkpoint_path, collection).unwrap();
        let resources = BTreeMap::new();
        let verified = Cell::new(0);
        let file_verified = || verified.set(verified.get() + 1);
        let plan = || StagingPlan {
            approved,
            resources: &resources,
            file_verified: &file_verified,
            checkpoint: Some(approved),
        };
        assert!(matches!(
            stage_mapped_folder(
                &mut store,
                &key,
                &inventory,
                &SyntheticSource {
                    changed_after_staging: true,
                    ..source
                },
                &preflight,
                || true,
                plan()
            ),
            Err(StageError::InventoryMismatch)
        ));
        assert!(store.head(&key).unwrap().is_none());
        drop(store);

        let mut store = Store::open(&checkpoint_path, collection).unwrap();
        let usage = store.quota_usage().unwrap();
        let resumed = stage_mapped_folder(
            &mut store,
            &key,
            &inventory,
            &RecheckOnly(&source),
            &preflight,
            || true,
            plan(),
        )
        .unwrap();
        let resumed_usage = store.quota_usage().unwrap();
        assert_eq!(resumed_usage.objects.used, usage.objects.used);
        assert_eq!(resumed_usage.manifests.used, usage.manifests.used);
        assert_eq!(verified.get(), 2);
        assert!(store.read_directory(&key, resumed).is_ok());
        assert!(store.head(&key).unwrap().is_none());

        let interrupted_path = scratch.0.join("interrupted-file.db");
        let mut store = Store::create(&interrupted_path, collection).unwrap();
        let interrupted = Cell::new(false);
        assert!(matches!(
            stage_mapped_folder(
                &mut store,
                &key,
                &inventory,
                &source,
                &preflight,
                || !interrupted.get(),
                StagingPlan {
                    file_verified: &|| interrupted.set(true),
                    ..plan()
                }
            ),
            Err(StageError::Cancelled)
        ));
        let root_id = key
            .folder_stage_id(approved, id(1).volume, id(1).file)
            .unwrap();
        assert!(matches!(
            store.read_directory(&key, root_id),
            Err(sqlite::Error::MissingDependency)
        ));
        drop(store);
        let mut store = Store::open(&interrupted_path, collection).unwrap();
        let usage = store.quota_usage().unwrap();
        assert_eq!(
            stage_mapped_folder(
                &mut store,
                &key,
                &inventory,
                &RecheckOnly(&source),
                &preflight,
                || true,
                plan()
            )
            .unwrap(),
            root_id
        );
        assert_eq!(
            store.quota_usage().unwrap().objects.used,
            usage.objects.used
        );
        assert!(store.head(&key).unwrap().is_none());

        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "documents::migration::stage::tests::stop_after_encrypted_file_commit",
            ])
            .env("MEXASAFE_STAGE_CHILD", "1")
            .current_dir(&scratch.0)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(offline.material_for_offline_custody())
            .unwrap();
        pipe.write_all(&sealed).unwrap();
        pipe.write_all(&preflight.recovery.envelope).unwrap();
        drop(pipe);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let exit = loop {
            if let Some(exit) = child.try_wait().unwrap() {
                break exit;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("staging child exceeded the 30-second limit");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert_eq!(exit.code(), Some(85));
        let mut reopened = Store::open(&scratch.0.join("abrupt.db"), collection).unwrap();
        assert!(reopened.head(&key).unwrap().is_none());
        let before = reopened.quota_usage().unwrap();
        let recovered = stage_mapped_folder(
            &mut reopened,
            &key,
            &inventory,
            &RecheckOnly(&source),
            &preflight,
            || true,
            plan(),
        )
        .unwrap();
        assert_eq!(recovered, root_id);
        assert_eq!(
            reopened.quota_usage().unwrap().objects.used,
            before.objects.used
        );
        let entries = reopened.read_directory(&key, recovered).unwrap();
        let Target::Directory(folder) = entries[0].target else {
            panic!("missing folder")
        };
        let files = reopened.read_directory(&key, folder).unwrap();
        let mut recovered_bytes = Vec::new();
        reopened
            .read_object(&key, &files[0].target, &mut recovered_bytes)
            .unwrap();
        assert_eq!(recovered_bytes, b"safe");
        assert!(reopened.head(&key).unwrap().is_none());
    }

    #[test]
    fn staged_file_verification_stops_when_setup_authority_ends() {
        let path = std::env::temp_dir().join(format!(
            "mexasafe-folder-verification-{:032x}",
            u128::from_le_bytes(fresh_id().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let collection = CollectionIdentity {
            vault: VaultId([4; 16]),
            collection: [5; 16],
            key_id: [6; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut store = Store::create(&scratch.0.join("folder.db"), collection).unwrap();
        let bytes = vec![7; vault_core::storage::object::CHUNK_BYTES * 3];
        let target = store
            .stage_object(
                &key,
                ResourceId([8; 16]),
                VersionId([9; 16]),
                bytes.len() as u64,
                bytes.as_slice(),
            )
            .unwrap();
        let calls = Cell::new(0);
        let result = verify_file_digest::<()>(
            |output| store.read_object(&key, &target, output),
            Sha256::digest(&bytes).into(),
            &|| {
                calls.set(calls.get() + 1);
                calls.get() < 3
            },
        );
        assert!(matches!(result, Err(StageError::Cancelled)));
        assert_eq!(calls.get(), 3);
    }
}
