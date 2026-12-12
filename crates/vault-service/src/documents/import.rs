//! Publish an opaque copy to an initialized collection after scoped approval.

use std::{
    collections::BTreeMap,
    io::{self, Read},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, MAX_ENTRIES, ManifestId, Name, Target},
    object::MAX_OBJECT_BYTES,
    sqlite::{self, Head, Store},
};
use vault_protocol::{ResourceId, SessionId, VersionId, broker::export::valid_windows_file_name};

use crate::{
    coordinator::{Coordinator, FileImportScope, PublishError},
    sessions::{ExecutionIdentity, RevokeReason},
};

use super::{
    DocumentError, Location, MAX_DIRECTORY_DEPTH, SavedVersion, file_insertion_index, fresh_id,
    locate_collection_file,
    migration::{
        FolderSource, Inventory, SourceIdentity, StageError, StagedSubtree, stage_subtree,
    },
    stage_changed_route, walk,
};

pub(crate) struct Request<'a> {
    pub(crate) session: SessionId,
    pub(crate) scope: FileImportScope,
    pub(crate) directories: &'a [[u8; 16]],
    pub(crate) dedicated_root: Option<ManifestId>,
    pub(crate) name: &'a Name,
    pub(crate) length: u64,
    pub(crate) sha256: [u8; 32],
}

impl Request<'_> {
    pub(crate) fn inventory(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe file import inventory v1\0");
        let scope = self.scope;
        digest.update(scope.collection.vault.0);
        digest.update(scope.collection.collection);
        digest.update(scope.collection.key_id);
        digest.update(scope.anchor.0);
        digest.update(scope.resource.0);
        if let Some(root) = self.dedicated_root {
            digest.update(b"Mexasafe dedicated root\0");
            digest.update(root.directory);
            digest.update(root.revision);
        }
        digest.update((self.directories.len() as u64).to_le_bytes());
        for directory in self.directories {
            digest.update(directory);
        }
        digest.update((self.name.as_str().len() as u64).to_le_bytes());
        digest.update(self.name.as_str().as_bytes());
        digest.update(self.length.to_le_bytes());
        digest.update(self.sha256);
        digest.finalize().into()
    }
}

/// The broker reserves a globally unused resource ID before staging. It
/// records the exact commit fingerprint in its catalog journal before the
/// root can become visible. A retry must reconcile that journal first.
#[expect(
    clippy::too_many_arguments,
    reason = "copy commits keep policy, staged data and transactional state explicit"
)]
pub(crate) fn import_copy(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: Request<'_>,
    source: impl Read,
    mut keep_running: impl FnMut() -> io::Result<()>,
    before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> io::Result<()>,
) -> Result<SavedVersion, DocumentError> {
    let authorize = || authority.authorize_file_import(caller, request.session, request.scope);
    authorize().map_err(DocumentError::Authority)?;
    let result = (|| {
        if key.identity() != request.scope.collection
            || request.inventory() != request.scope.inventory
        {
            return Err(DocumentError::InvalidLocation);
        }
        if request.length > MAX_OBJECT_BYTES {
            return Err(DocumentError::TooLarge);
        }
        if !valid_windows_file_name(request.name.as_str()) {
            return Err(DocumentError::InvalidLocation);
        }
        let (head, parents, leaf, mut entries) = if let Some(initial) = request.dedicated_root {
            dedicated_destination(store, key, initial, request.directories)?
        } else {
            let Location {
                head,
                parents,
                leaf,
                entries,
                ..
            } = locate_collection_file(
                store,
                key,
                request.scope.collection.vault,
                request.scope.anchor,
                request.directories,
            )?;
            (head, parents, leaf, entries)
        };
        let index = file_insertion_index(&entries, request.name, request.scope.resource)?;
        if entries.len() >= MAX_ENTRIES {
            return Err(DocumentError::FolderFull);
        }
        let name = Name::new(request.name.as_str()).map_err(|_| DocumentError::InvalidLocation)?;
        let version = VersionId(fresh_id().map_err(DocumentError::Entropy)?);
        let write = store.begin_version_write()?;
        let (target, actual) = {
            let check = || {
                keep_running()?;
                authorize().map_err(|_| io::ErrorKind::PermissionDenied.into())
            };
            let mut input = VerifiedSource {
                source,
                digest: Sha256::new(),
                check,
            };
            let target = write.stage_object(
                key,
                request.scope.resource,
                version,
                request.length,
                &mut input,
            )?;
            let actual: [u8; 32] = input.digest.finalize().into();
            (target, actual)
        };
        if actual != request.sha256 {
            return Err(DocumentError::ContentMismatch);
        }
        entries.insert(index, vault_core::storage::manifest::Entry { name, target });
        let root = stage_changed_route(&write, key, parents, leaf, &entries)?;
        let prepared = write.prepare(key, head, root)?;
        keep_running().map_err(sqlite::Error::Io)?;
        authorize().map_err(DocumentError::Authority)?;
        before_publish(prepared.fingerprint(), version).map_err(sqlite::Error::Io)?;
        keep_running().map_err(sqlite::Error::Io)?;
        let head = authority
            .publish_file_import(caller, request.session, request.scope, || {
                write.publish(prepared)
            })
            .map_err(|error| match error {
                PublishError::Authority(error) => DocumentError::Authority(error),
                PublishError::Storage(error) => DocumentError::Storage(error),
            })?;
        Ok(SavedVersion { head, version })
    })();
    if result.is_err() {
        let _ = authority.revoke(request.session, RevokeReason::VerificationFailed);
    }
    result
}

fn dedicated_destination(
    store: &Store,
    key: &CollectionKey,
    initial: ManifestId,
    directories: &[[u8; 16]],
) -> Result<(Head, Vec<super::Ancestor>, ManifestId, Vec<Entry>), DocumentError> {
    let head = store.head(key)?.ok_or(DocumentError::MissingDocument)?;
    if directories.len() > MAX_DIRECTORY_DEPTH
        || head.root.directory != initial.directory
        || store.head_at(key, 1)?.root != initial
    {
        return Err(DocumentError::InvalidLocation);
    }
    let (parents, leaf, entries) = walk(store, key, head.root, directories)?;
    Ok((head, parents, leaf, entries))
}

pub(crate) struct FolderCopyRequest<'a> {
    pub session: SessionId,
    pub scope: FileImportScope,
    pub directories: &'a [[u8; 16]],
    pub dedicated_root: ManifestId,
    pub name: &'a Name,
    pub inventory: &'a Inventory,
    pub resources: &'a BTreeMap<SourceIdentity, ResourceId>,
}

impl FolderCopyRequest<'_> {
    pub(crate) fn inventory_binding(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe folder copy inventory v1\0");
        digest.update(self.scope.collection.vault.0);
        digest.update(self.scope.collection.collection);
        digest.update(self.scope.collection.key_id);
        digest.update(self.scope.anchor.0);
        digest.update(self.scope.resource.0);
        digest.update(self.dedicated_root.directory);
        digest.update(self.dedicated_root.revision);
        digest.update((self.directories.len() as u64).to_le_bytes());
        for directory in self.directories {
            digest.update(directory);
        }
        digest.update((self.name.as_str().len() as u64).to_le_bytes());
        digest.update(self.name.as_str().as_bytes());
        digest.update(self.inventory.fingerprint());
        digest.update((self.resources.len() as u64).to_le_bytes());
        for (source, resource) in self.resources {
            digest.update(source.volume.to_le_bytes());
            digest.update(source.file);
            digest.update(resource.0);
        }
        digest.finalize().into()
    }
}

#[derive(Debug)]
pub(crate) enum FolderCopyError<E> {
    Document(DocumentError),
    Staging(StageError<E>),
}

impl<E> From<DocumentError> for FolderCopyError<E> {
    fn from(value: DocumentError) -> Self {
        Self::Document(value)
    }
}

/// The journal callback must record the exact commit and all staged routes before publication.
#[expect(
    clippy::too_many_arguments,
    reason = "folder copy commits keep authorization and transaction inputs explicit"
)]
pub(crate) fn import_folder_copy<S: FolderSource>(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: FolderCopyRequest<'_>,
    source: &S,
    keep_running: impl Fn() -> bool,
    before_publish: impl FnOnce(sqlite::CommitFingerprint, &StagedSubtree) -> io::Result<()>,
) -> Result<Head, FolderCopyError<S::Error>> {
    let authorize = || authority.authorize_file_import(caller, request.session, request.scope);
    authorize().map_err(DocumentError::Authority)?;
    let current = || keep_running() && authorize().is_ok();
    let result = (|| {
        if key.identity() != request.scope.collection
            || request.inventory_binding() != request.scope.inventory
            || !valid_windows_file_name(request.name.as_str())
            || request.directories.len() + 1 + request.inventory.directory_depth()
                > MAX_DIRECTORY_DEPTH
            || request
                .resources
                .values()
                .any(|id| *id == request.scope.anchor || *id == request.scope.resource)
        {
            return Err(DocumentError::InvalidLocation.into());
        }
        let (head, parents, leaf, mut entries) =
            dedicated_destination(store, key, request.dedicated_root, request.directories)?;
        let index = file_insertion_index(&entries, request.name, request.scope.resource)?;
        if entries.len() >= MAX_ENTRIES {
            return Err(DocumentError::FolderFull.into());
        }
        let name = Name::new(request.name.as_str()).map_err(|_| DocumentError::InvalidLocation)?;
        let write = store
            .begin_version_write()
            .map_err(DocumentError::Storage)?;
        let mut staged = stage_subtree(
            &write,
            key,
            request.inventory,
            request.inventory.fingerprint(),
            source,
            request.resources,
            &current,
        )
        .map_err(FolderCopyError::Staging)?;
        for file in &mut staged.files {
            file.directories
                .splice(0..0, request.directories.iter().copied());
        }
        entries.insert(
            index,
            Entry {
                name,
                target: Target::Directory(staged.root),
            },
        );
        let root = stage_changed_route(&write, key, parents, leaf, &entries)?;
        let prepared = write
            .prepare(key, head, root)
            .map_err(DocumentError::Storage)?;
        if !current() {
            return Err(FolderCopyError::Staging(StageError::Cancelled));
        }
        before_publish(prepared.fingerprint(), &staged)
            .map_err(|error| DocumentError::Storage(sqlite::Error::Io(error)))?;
        if !keep_running() {
            return Err(FolderCopyError::Staging(StageError::Cancelled));
        }
        authority
            .publish_file_import(caller, request.session, request.scope, || {
                write.publish(prepared)
            })
            .map_err(|error| match error {
                PublishError::Authority(error) => DocumentError::Authority(error).into(),
                PublishError::Storage(error) => DocumentError::Storage(error).into(),
            })
    })();
    if result.is_err() {
        let _ = authority.revoke(request.session, RevokeReason::VerificationFailed);
    }
    result
}

struct VerifiedSource<R, C> {
    source: R,
    check: C,
    digest: Sha256,
}

impl<R: Read, C: FnMut() -> io::Result<()>> Read for VerifiedSource<R, C> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        (self.check)()?;
        let received = self.source.read(bytes)?;
        (self.check)()?;
        let read = bytes.get(..received).ok_or(io::ErrorKind::InvalidData)?;
        self.digest.update(read);
        Ok(received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, AuthenticationEvidence},
        sessions::PresenceProfile,
    };
    use vault_core::{
        policy::{Grant, PrincipalId},
        storage::{
            envelope::CollectionIdentity,
            manifest::{Entry, ManifestId, Target},
        },
    };
    use vault_protocol::{Operation, ProfileId, ResourceId, VaultId};

    #[test]
    fn folder_copy_journals_the_authenticated_tree_before_publication() {
        use super::super::migration::{Entry as SourceEntry, FileSource, Folder, Item};

        const SOURCE_ROOT: SourceIdentity = SourceIdentity {
            volume: 1,
            file: [21; 16],
        };
        const SOURCE_FILE: SourceIdentity = SourceIdentity {
            volume: 1,
            file: [22; 16],
        };
        struct Source;
        impl FolderSource for Source {
            type Error = ();
            type Reader = &'static [u8];

            fn open_file(&self, file: FileSource<'_>) -> Result<Self::Reader, ()> {
                assert!(file.root == SOURCE_ROOT && file.identity == SOURCE_FILE);
                Ok(b"payload")
            }

            fn rescan(&self, _: &dyn Fn() -> bool) -> Result<Inventory, ()> {
                Ok(Inventory::new(Folder {
                    identity: SOURCE_ROOT,
                    access_digest: None,
                    entries: vec![SourceEntry {
                        name: Name::new("extensionless").unwrap(),
                        item: Item::File {
                            identity: SOURCE_FILE,
                            access_digest: None,
                            length: 7,
                            sha256: Sha256::digest(b"payload").into(),
                        },
                    }],
                })
                .unwrap())
            }
        }

        let scratch = std::env::temp_dir().join(format!(
            "mexasafe-folder-import-{:032x}",
            u128::from_le_bytes(fresh_id().unwrap())
        ));
        std::fs::create_dir(&scratch).unwrap();
        let collection = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut store = Store::create(&scratch.join("vault.db"), collection).unwrap();
        let root = ManifestId {
            directory: [4; 16],
            revision: [5; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let prepared = store.prepare(&key, None, root).unwrap();
        let before = store.publish(prepared).unwrap();
        let quota = store.quota_usage().unwrap();
        let anchor = ResourceId([6; 16]);
        let file = ResourceId([7; 16]);
        let caller = ExecutionIdentity {
            principal: PrincipalId([8; 16]),
            logon: 1,
            windows_session: 1,
            process_instance: [9; 16],
            profile: ProfileId([10; 16]),
        };
        let authority = Coordinator::new(
            [11; 8],
            4,
            vec![Grant {
                principal: caller.principal,
                vault: collection.vault,
                resources: vec![anchor],
                operations: vec![Operation::Create],
            }],
        );
        let intent = ApprovalIntent {
            execution: caller,
            vault: collection.vault,
            resources: vec![anchor],
            operations: vec![Operation::Create],
            credential: [12; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let inventory = Source.rescan(&|| true).unwrap();
        let resources = BTreeMap::from([(SOURCE_FILE, file)]);
        let name = Name::new("Source folder").unwrap();
        let mut request = FolderCopyRequest {
            session: SessionId([0; 16]),
            scope: FileImportScope {
                collection,
                anchor,
                resource: ResourceId([13; 16]),
                inventory: [0; 32],
            },
            directories: &[],
            dedicated_root: root,
            name: &name,
            inventory: &inventory,
            resources: &resources,
        };
        request.scope.inventory = request.inventory_binding();
        for revoke in [true, false] {
            let attempt = authority
                .begin_file_import_authentication(u64::MAX, intent.clone(), request.scope)
                .unwrap();
            let evidence = AuthenticationEvidence {
                challenge: attempt.challenge,
                credential: intent.credential,
                execution: caller,
                presence_profile: intent.presence_profile,
                presence_valid_until: u64::MAX,
            };
            authority
                .validate_file_import_approval(attempt.session, &evidence, request.scope)
                .unwrap();
            authority.activate(attempt.session, evidence).unwrap();
            let mut observed = None;
            let result = import_folder_copy(
                &authority,
                &mut store,
                &key,
                caller,
                FolderCopyRequest {
                    session: attempt.session,
                    ..request
                },
                &Source,
                || true,
                |fingerprint, staged| {
                    assert_eq!(staged.files.len(), 1);
                    let staged_file = &staged.files[0];
                    assert_eq!(staged_file.resource, file);
                    assert_eq!(staged_file.directories, [staged.root.directory]);
                    observed = Some((fingerprint, staged.root, staged_file.version));
                    if revoke {
                        authority
                            .revoke(attempt.session, RevokeReason::VerificationFailed)
                            .unwrap();
                    }
                    Ok(())
                },
            );
            let (_, subtree, version) = observed.unwrap();
            if revoke {
                assert!(matches!(
                    result,
                    Err(FolderCopyError::Document(DocumentError::Authority(_)))
                ));
                assert_eq!(store.head(&key).unwrap(), Some(before));
                assert_eq!(store.quota_usage().unwrap(), quota);
            } else {
                let head = result.unwrap();
                let entries = store.read_directory(&key, head.root).unwrap();
                assert_eq!(entries[0].name.as_str(), name.as_str());
                assert!(matches!(entries[0].target, Target::Directory(id) if id == subtree));
                let files = store.read_directory(&key, subtree).unwrap();
                assert!(
                    matches!(files[0].target, Target::File { object, version: saved, .. } if object == file && saved == version)
                );
            }
        }
        drop(store);
        std::fs::remove_dir_all(scratch).unwrap();
    }

    #[test]
    fn changed_source_rolls_back_import_and_fresh_approval_can_publish() {
        verify_copy_rollback(false);
    }

    #[test]
    fn dedicated_copy_updates_only_the_approved_nested_directory() {
        verify_copy_rollback(true);
    }

    fn verify_copy_rollback(dedicated: bool) {
        let scratch = std::env::temp_dir().join(format!(
            "mexasafe-copy-import-{:032x}",
            u128::from_le_bytes(fresh_id().unwrap())
        ));
        std::fs::create_dir(&scratch).unwrap();
        let collection = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut store = Store::create(&scratch.join("vault.db"), collection).unwrap();
        let anchor = ResourceId([4; 16]);
        let added = ResourceId([5; 16]);
        let root = ManifestId {
            directory: [7; 16],
            revision: [8; 16],
        };
        let child = ManifestId {
            directory: [16; 16],
            revision: [17; 16],
        };
        let entry = if dedicated {
            store.stage_directory(&key, child, &[]).unwrap();
            Entry {
                name: Name::new("nested").unwrap(),
                target: Target::Directory(child),
            }
        } else {
            let target = store
                .stage_object(&key, anchor, VersionId([6; 16]), 1, &b"a"[..])
                .unwrap();
            Entry {
                name: Name::new("anchor").unwrap(),
                target,
            }
        };
        let (base, destination) = if dedicated {
            store.stage_directory(&key, root, &[]).unwrap();
            let prepared = store.prepare(&key, None, root).unwrap();
            let initial = store.publish(prepared).unwrap();
            let with_child = ManifestId {
                revision: [18; 16],
                ..root
            };
            (Some(initial), with_child)
        } else {
            (None, root)
        };
        store.stage_directory(&key, destination, &[entry]).unwrap();
        let prepared = store.prepare(&key, base, destination).unwrap();
        let previous = store.publish(prepared).unwrap();
        let quota = store.quota_usage().unwrap();
        let caller = ExecutionIdentity {
            principal: PrincipalId([9; 16]),
            logon: 10,
            windows_session: 11,
            process_instance: [12; 16],
            profile: ProfileId([13; 16]),
        };
        let authority = Coordinator::new(
            [14; 8],
            4,
            vec![Grant {
                principal: caller.principal,
                vault: collection.vault,
                resources: vec![anchor],
                operations: vec![Operation::Create],
            }],
        );
        let intent = ApprovalIntent {
            execution: caller,
            vault: collection.vault,
            resources: vec![anchor],
            operations: vec![Operation::Create],
            credential: [15; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let name = Name::new("extensionless").unwrap();
        let nested = [child.directory];
        let mut request = Request {
            session: SessionId([0; 16]),
            scope: FileImportScope {
                collection,
                anchor,
                resource: added,
                inventory: [0; 32],
            },
            directories: if dedicated { &nested } else { &[] },
            dedicated_root: dedicated.then_some(root),
            name: &name,
            length: 2,
            sha256: Sha256::digest([0xff, 0x00]).into(),
        };
        request.scope.inventory = request.inventory();
        let mut copies = vec![([0x00, 0xff], request.directories, false)];
        if dedicated {
            copies.push(([0xff, 0x00], &[], false));
        }
        copies.push(([0xff, 0x00], request.directories, true));
        for (bytes, directories, should_commit) in copies {
            let attempt = authority
                .begin_file_import_authentication(u64::MAX, intent.clone(), request.scope)
                .unwrap();
            let evidence = AuthenticationEvidence {
                challenge: attempt.challenge,
                credential: intent.credential,
                execution: caller,
                presence_profile: intent.presence_profile,
                presence_valid_until: u64::MAX,
            };
            authority
                .validate_file_import_approval(attempt.session, &evidence, request.scope)
                .unwrap();
            authority.activate(attempt.session, evidence).unwrap();
            let result = import_copy(
                &authority,
                &mut store,
                &key,
                caller,
                Request {
                    session: attempt.session,
                    directories,
                    ..request
                },
                &bytes[..],
                || Ok(()),
                |_, _| {
                    assert!(should_commit);
                    Ok(())
                },
            );
            if should_commit {
                let saved = result.unwrap();
                assert_eq!(
                    store.previous_head(&key, saved.head).unwrap(),
                    Some(previous)
                );
                let mut entries = store.read_directory(&key, saved.head.root).unwrap();
                if dedicated {
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0].name.as_str(), "nested");
                    let Target::Directory(updated) = entries[0].target else {
                        panic!("Expected the published nested directory");
                    };
                    assert_eq!(updated.directory, child.directory);
                    assert_ne!(updated.revision, child.revision);
                    assert!(store.read_directory(&key, child).unwrap().is_empty());
                    entries = store.read_directory(&key, updated).unwrap();
                    assert_eq!(entries.len(), 1);
                } else {
                    assert_eq!(entries.len(), 2);
                }
                let imported_entry = entries.last().unwrap();
                assert_eq!(imported_entry.name.as_str(), "extensionless");
                let mut imported = Vec::new();
                store
                    .read_object(&key, &imported_entry.target, &mut imported)
                    .unwrap();
                assert_eq!(imported, bytes);
            } else {
                if directories == request.directories {
                    assert!(matches!(result, Err(DocumentError::ContentMismatch)));
                } else {
                    assert!(matches!(result, Err(DocumentError::InvalidLocation)));
                }
                assert_eq!(store.head(&key).unwrap(), Some(previous));
                assert_eq!(store.quota_usage().unwrap(), quota);
            }
        }
        drop(store);
        std::fs::remove_dir_all(scratch).unwrap();
    }
}
