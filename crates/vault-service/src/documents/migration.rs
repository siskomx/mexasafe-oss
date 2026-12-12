//! A bounded inventory of a selected folder before any vault writes.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{
        manifest::{MAX_ENTRIES, Name},
        object::MAX_OBJECT_BYTES,
    },
};

use crate::coordinator::SetupScope;

use super::MAX_DIRECTORY_DEPTH;

mod preflight;
mod publish;
mod resources;
mod resume;
mod stage;
#[cfg(windows)]
pub use preflight::available_space;
#[cfg(windows)]
pub(crate) use preflight::check_inventory_capacity;
pub use preflight::{Preflight, PreflightError};
pub use publish::migrate_folder;
pub use resources::FolderGrantScope;
pub use resources::ResourceMap;
pub use resume::{MigrationApproval, stage_or_resume_folder};
pub use stage::{
    FileSource, FolderSource, SourceDirectory, StageError, StagedSubtree, StagedSubtreeFile,
    stage_folder, stage_subtree,
};

pub(crate) const MAX_INVENTORY_ENTRIES: usize = 65_536;

/// Protected target and approved inventory for one installed folder setup.
pub struct ConfiguredMigration {
    pub operator: PrincipalId,
    pub scope: SetupScope,
    pub folder_label: String,
    pub reserve_bytes: u64,
    pub resources: ResourceMap,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourceIdentity {
    pub volume: u64,
    pub file: [u8; 16],
}

pub struct Folder {
    pub identity: SourceIdentity,
    pub access_digest: Option<[u8; 32]>,
    pub entries: Vec<Entry>,
}

pub struct Entry {
    pub name: Name,
    pub item: Item,
}

pub enum Item {
    Folder(Folder),
    File {
        identity: SourceIdentity,
        access_digest: Option<[u8; 32]>,
        length: u64,
        sha256: [u8; 32],
    },
}

pub struct Inventory {
    root: Folder,
    entries: usize,
    bytes: u64,
    depth: usize,
    content_fingerprint: [u8; 32],
    permission_fingerprint: Option<[u8; 32]>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    LimitExceeded,
    NameCollision,
    InvalidIdentity,
    DuplicateIdentity,
    CrossVolume,
    IncompletePermissions,
}

impl Inventory {
    pub fn new(mut root: Folder) -> Result<Self, Error> {
        let mut builder = Builder {
            volume: root.identity.volume,
            identities: BTreeSet::new(),
            entries: 0,
            bytes: 0,
            depth: 0,
            digest: Sha256::new(),
            permissions: root.access_digest.map(|_| {
                let mut digest = Sha256::new();
                digest.update(b"Mexasafe selected folder inventory v2");
                digest
            }),
        };
        builder
            .digest
            .update(b"Mexasafe selected folder inventory v1");
        builder.record_folder(&mut root, 0)?;
        let content_fingerprint = builder.digest.finalize().into();
        Ok(Self {
            root,
            entries: builder.entries,
            bytes: builder.bytes,
            depth: builder.depth,
            content_fingerprint,
            permission_fingerprint: builder.permissions.map(|mut permissions| {
                permissions.update(content_fingerprint);
                permissions.finalize().into()
            }),
        })
    }

    pub fn root(&self) -> &Folder {
        &self.root
    }
    pub fn entry_count(&self) -> usize {
        self.entries
    }
    pub fn file_count(&self) -> u32 {
        fn count(folder: &Folder) -> u32 {
            folder
                .entries
                .iter()
                .map(|entry| match &entry.item {
                    Item::Folder(child) => count(child),
                    Item::File { .. } => 1,
                })
                .sum()
        }
        count(&self.root)
    }
    pub fn total_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn directory_depth(&self) -> usize {
        self.depth
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.permission_fingerprint
            .unwrap_or(self.content_fingerprint)
    }

    /// Existing protected rows and checkpoints can still use their exact v1 digest.
    pub fn matches_fingerprint(&self, approved: [u8; 32]) -> bool {
        self.fingerprint() == approved || self.content_fingerprint == approved
    }
}

struct Builder {
    volume: u64,
    identities: BTreeSet<SourceIdentity>,
    entries: usize,
    bytes: u64,
    depth: usize,
    digest: Sha256,
    permissions: Option<Sha256>,
}

impl Builder {
    fn record_folder(&mut self, folder: &mut Folder, depth: usize) -> Result<(), Error> {
        if depth > MAX_DIRECTORY_DEPTH
            || folder.entries.len() > MAX_ENTRIES
            || folder.entries.len() > MAX_INVENTORY_ENTRIES - self.entries
        {
            return Err(Error::LimitExceeded);
        }
        self.entries += folder.entries.len();
        self.depth = self.depth.max(depth);
        self.digest.update([1]);
        self.record_identity(folder.identity)?;
        self.record_access(folder.access_digest)?;
        self.digest
            .update((folder.entries.len() as u32).to_le_bytes());
        folder
            .entries
            .sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let mut names = BTreeSet::new();
        for entry in &mut folder.entries {
            if !names.insert(entry.name.as_str().to_uppercase()) {
                return Err(Error::NameCollision);
            }
            let name = entry.name.as_str().as_bytes();
            self.digest.update((name.len() as u16).to_le_bytes());
            self.digest.update(name);
            match &mut entry.item {
                Item::Folder(child) => self.record_folder(child, depth + 1)?,
                Item::File {
                    identity,
                    access_digest,
                    length,
                    sha256,
                } => {
                    if *length > MAX_OBJECT_BYTES {
                        return Err(Error::LimitExceeded);
                    }
                    self.bytes = self
                        .bytes
                        .checked_add(*length)
                        .ok_or(Error::LimitExceeded)?;
                    self.digest.update([2]);
                    self.record_identity(*identity)?;
                    self.record_access(*access_digest)?;
                    self.digest.update(length.to_le_bytes());
                    self.digest.update(sha256);
                }
            }
        }
        Ok(())
    }

    fn record_identity(&mut self, identity: SourceIdentity) -> Result<(), Error> {
        if identity.file == [0; 16] {
            return Err(Error::InvalidIdentity);
        }
        if identity.volume != self.volume {
            return Err(Error::CrossVolume);
        }
        if !self.identities.insert(identity) {
            return Err(Error::DuplicateIdentity);
        }
        self.digest.update(identity.volume.to_le_bytes());
        self.digest.update(identity.file);
        Ok(())
    }

    fn record_access(&mut self, access_digest: Option<[u8; 32]>) -> Result<(), Error> {
        match (&mut self.permissions, access_digest) {
            (Some(hash), Some(digest)) => hash.update(digest),
            (None, None) => {}
            _ => return Err(Error::IncompletePermissions),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(file: u8) -> SourceIdentity {
        SourceIdentity {
            volume: 9,
            file: [file; 16],
        }
    }

    fn file(name: &str, identity: SourceIdentity, digest: u8) -> Entry {
        Entry {
            name: Name::new(name).unwrap(),
            item: Item::File {
                identity,
                access_digest: None,
                length: 3,
                sha256: [digest; 32],
            },
        }
    }

    fn tree(entries: Vec<Entry>) -> Folder {
        Folder {
            identity: id(1),
            access_digest: None,
            entries,
        }
    }

    #[test]
    fn inventory_fingerprint_binds_content_and_identity_independently_of_enumeration_order() {
        let ordered =
            Inventory::new(tree(vec![file("a.txt", id(2), 8), file("b.txt", id(3), 9)])).unwrap();
        let reversed =
            Inventory::new(tree(vec![file("b.txt", id(3), 9), file("a.txt", id(2), 8)])).unwrap();
        assert_eq!(ordered.fingerprint(), reversed.fingerprint());
        assert_eq!(ordered.total_bytes(), 6);
        assert_eq!(ordered.entry_count(), 2);
        assert_eq!(reversed.root().entries[0].name.as_str(), "a.txt");
        let changed =
            Inventory::new(tree(vec![file("a.txt", id(2), 9), file("b.txt", id(3), 9)])).unwrap();
        let replaced =
            Inventory::new(tree(vec![file("a.txt", id(4), 8), file("b.txt", id(3), 9)])).unwrap();
        assert_ne!(ordered.fingerprint(), changed.fingerprint());
        assert_ne!(ordered.fingerprint(), replaced.fingerprint());
    }

    #[test]
    fn permissions_bind_every_entry_without_changing_legacy_fingerprints() {
        let source = || tree(vec![file("a.txt", id(2), 8), file("b.txt", id(3), 9)]);
        let legacy = Inventory::new(source()).unwrap().fingerprint();
        let with_access = |root_access, file_access, reverse| {
            let mut tree = source();
            tree.access_digest = Some([root_access; 32]);
            for (entry, value) in tree.entries.iter_mut().zip([file_access, Some([4; 32])]) {
                let Item::File { access_digest, .. } = &mut entry.item else {
                    panic!("expected file in fixture");
                };
                *access_digest = value;
            }
            if reverse {
                tree.entries.reverse();
            }
            Inventory::new(tree)
        };
        let original = with_access(1, Some([2; 32]), false).unwrap();
        let fingerprint = original.fingerprint();
        assert_ne!(legacy, fingerprint);
        assert!(original.matches_fingerprint(legacy));
        assert_eq!(
            with_access(1, Some([2; 32]), true).unwrap().fingerprint(),
            fingerprint
        );
        assert!(
            !with_access(2, Some([2; 32]), false)
                .unwrap()
                .matches_fingerprint(fingerprint)
        );
        assert!(
            !with_access(1, Some([3; 32]), false)
                .unwrap()
                .matches_fingerprint(fingerprint)
        );
        assert!(matches!(
            with_access(1, None, false),
            Err(Error::IncompletePermissions)
        ));
    }

    #[test]
    fn protected_resource_paths_require_the_reviewed_file_and_permissions() {
        use vault_protocol::ResourceId;

        let mut selected_file = file("Draft.txt", id(3), 9);
        let Item::File { access_digest, .. } = &mut selected_file.item else {
            panic!("expected fixture file");
        };
        *access_digest = Some([3; 32]);
        let inventory = Inventory::new(Folder {
            identity: id(1),
            access_digest: Some([1; 32]),
            entries: vec![Entry {
                name: Name::new("folder").unwrap(),
                item: Item::Folder(Folder {
                    identity: id(2),
                    access_digest: Some([2; 32]),
                    entries: vec![selected_file],
                }),
            }],
        })
        .unwrap();
        let resource = ResourceId([5; 16]);
        let mut map = ResourceMap::default();
        map.insert(r"folder\Draft.txt", resource).unwrap();
        assert_eq!(
            map.resolve(&inventory, inventory.fingerprint()).unwrap()[&id(3)],
            resource
        );
        assert!(
            map.resolve(&inventory, inventory.content_fingerprint)
                .is_none()
        );
        for path in [r"folder\draft.txt", "folder", r"folder\Draft.txt\nested"] {
            let mut invalid = ResourceMap::default();
            invalid.insert(path, resource).unwrap();
            assert!(
                invalid
                    .resolve(&inventory, inventory.fingerprint())
                    .is_none()
            );
        }
    }

    #[test]
    fn inventory_rejects_ambiguous_names_reused_ids_and_volume_crossings() {
        assert!(matches!(
            Inventory::new(tree(vec![
                file("Draft.txt", id(2), 8),
                file("DRAFT.TXT", id(3), 9)
            ])),
            Err(Error::NameCollision)
        ));
        assert!(matches!(
            Inventory::new(tree(vec![file("a.txt", id(2), 8), file("b.txt", id(2), 9)])),
            Err(Error::DuplicateIdentity)
        ));
        assert!(matches!(
            Inventory::new(tree(vec![file(
                "a.txt",
                SourceIdentity {
                    volume: 10,
                    ..id(2)
                },
                8
            )])),
            Err(Error::CrossVolume)
        ));
        let folders = vec![Entry {
            name: Name::new("cycle").unwrap(),
            item: Item::Folder(tree(Vec::new())),
        }];
        assert!(matches!(
            Inventory::new(tree(folders)),
            Err(Error::DuplicateIdentity)
        ));
    }
}
