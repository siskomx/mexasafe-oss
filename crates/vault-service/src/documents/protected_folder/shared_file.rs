//! Read and publish one explicitly shared file in a mounted protected collection.

use std::io::{self, Read, Seek, Write};

use vault_core::storage::{envelope::CollectionIdentity, object::Snapshot};
use vault_protocol::sharing::snapshot::MAX_EXTENDED_SHARED_BYTES;

use super::{
    Change, DocumentError, Head, PreparedCommit, ProtectedStore, ResourceId, Target, VersionId,
    VersionWrite,
};
use crate::documents::SavedVersion;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SharedFileRoute {
    pub(crate) collection: CollectionIdentity,
    pub(crate) resource: ResourceId,
    pub(crate) relative_path: String,
}

#[cfg(any(
    test,
    all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
))]
impl ProtectedStore<'_> {
    pub(crate) fn share_source_resource(&self, path: &str) -> Result<ResourceId, DocumentError> {
        match self.entry(path)?.map(|entry| entry.target) {
            Some(Target::File { object, .. }) => Ok(object),
            Some(Target::Directory(_)) => Err(DocumentError::InvalidLocation),
            None => Err(DocumentError::MissingDocument),
        }
    }
}

impl SharedFileRoute {
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn grant_binding(&self) -> [u8; 32] {
        crate::installed_policy::protected_share_binding(
            self.collection,
            self.resource,
            &self.relative_path,
        )
    }

    fn target(&self, store: &ProtectedStore<'_>) -> Result<Target, DocumentError> {
        if store.key.identity() != self.collection {
            return Err(DocumentError::WrongVault);
        }
        let entry = store
            .entry(&self.relative_path)?
            .ok_or(DocumentError::MissingDocument)?;
        if !matches!(entry.target, Target::File { object, .. } if object == self.resource) {
            return Err(DocumentError::InvalidLocation);
        }
        Ok(entry.target)
    }

    pub(crate) fn capture(
        &self,
        store: &ProtectedStore<'_>,
        recipient_limit: u32,
        backing: impl Read + Write + Seek + Send + 'static,
        mut current: impl FnMut() -> io::Result<()>,
    ) -> Result<(VersionId, u32, Snapshot), DocumentError> {
        let target = self.target(store)?;
        let Target::File {
            version, length, ..
        } = target
        else {
            return Err(DocumentError::MissingDocument);
        };
        let limit = recipient_limit.min(MAX_EXTENDED_SHARED_BYTES);
        if length > u64::from(limit) {
            return Err(DocumentError::TooLarge);
        }
        current().map_err(vault_core::storage::sqlite::Error::Io)?;
        let content = store.store.snapshot_object_to(
            store.key,
            &target,
            limit as usize,
            backing,
            &mut current,
        )?;
        current().map_err(vault_core::storage::sqlite::Error::Io)?;
        Ok((version, length as u32, content))
    }

    pub(crate) fn publish(
        &self,
        store: &mut ProtectedStore<'_>,
        base_version: VersionId,
        length: u32,
        plaintext: &mut dyn Read,
        publish: impl FnOnce(VersionWrite<'_>, PreparedCommit) -> Result<Head, DocumentError>,
    ) -> Result<SavedVersion, DocumentError> {
        if length > MAX_EXTENDED_SHARED_BYTES {
            return Err(DocumentError::TooLarge);
        }
        let expected = self.target(store)?;
        let Target::File { version, .. } = expected else {
            return Err(DocumentError::MissingDocument);
        };
        if version != base_version {
            return Err(DocumentError::StaleVersion);
        }
        let mut committed = None;
        let result = store.change(
            Change::Save {
                path: &self.relative_path,
                expected: &expected,
                length: u64::from(length),
                plaintext,
                last_write_time: None,
            },
            |write, prepared| {
                let head = publish(write, prepared)?;
                committed = Some(head);
                Ok(head)
            },
        )?;
        let (Some(Target::File { version, .. }), Some(head)) = (result, committed) else {
            return Err(DocumentError::InvalidLocation);
        };
        Ok(SavedVersion { head, version })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io::Cursor, path::PathBuf};
    use vault_core::storage::{envelope::CollectionKey, manifest::ManifestId, sqlite::Store};
    use vault_protocol::VaultId;

    fn publish(write: VersionWrite<'_>, commit: PreparedCommit) -> Result<Head, DocumentError> {
        Ok(write.publish(commit)?)
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn native_share_requires_current_version_and_exact_file_at_the_approved_path() {
        let temporary = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-native-share-{:032x}.db",
            u128::from_le_bytes(super::super::new_id().unwrap()),
        )));
        let collection = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut store = Store::create(&temporary.0, collection).unwrap();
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
        let name = "sheet.xlsx";
        let file = folder
            .change(Change::NewFile(name), publish)
            .unwrap()
            .unwrap();
        let Target::File {
            object, version, ..
        } = file
        else {
            panic!("file expected")
        };
        let route = SharedFileRoute {
            collection,
            resource: object,
            relative_path: name.into(),
        };
        assert_eq!(folder.share_source_resource(name).unwrap(), object);
        assert!(matches!(
            folder.share_source_resource("missing.xlsx"),
            Err(DocumentError::MissingDocument)
        ));
        folder
            .change(Change::NewDirectory("Reports"), publish)
            .unwrap();
        assert!(matches!(
            folder.share_source_resource("Reports"),
            Err(DocumentError::InvalidLocation)
        ));
        let committed = route
            .publish(&mut folder, version, 3, &mut &b"new"[..], publish)
            .unwrap();
        assert!(matches!(
            route.publish(
                &mut folder,
                version,
                0,
                &mut io::empty(),
                |_, _| unreachable!()
            ),
            Err(DocumentError::StaleVersion),
        ));
        let (version, length, mut snapshot) = route
            .capture(&folder, 3, Cursor::new(Vec::<u8>::new()), || Ok(()))
            .unwrap();
        assert_eq!((version, length), (committed.version, 3));
        let mut bytes = [0; 3];
        snapshot.read_range(0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"new");

        let checks = Cell::new(0);
        let closed = route.capture(&folder, 3, Cursor::new(Vec::<u8>::new()), || {
            checks.set(checks.get() + 1);
            if checks.get() > 1 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        });
        assert!(closed.is_err());
        let current = folder.entry(name).unwrap().unwrap().target;
        folder
            .change(
                Change::Rename {
                    source: name,
                    expected: &current,
                    destination: "renamed.xlsx",
                    replace: false,
                },
                publish,
            )
            .unwrap();
        folder.change(Change::NewFile(name), publish).unwrap();
        assert_eq!(
            folder.share_source_resource("renamed.xlsx").unwrap(),
            object
        );
        assert_ne!(folder.share_source_resource(name).unwrap(), object);
        assert!(matches!(
            route.target(&folder),
            Err(DocumentError::InvalidLocation)
        ));
    }
}
