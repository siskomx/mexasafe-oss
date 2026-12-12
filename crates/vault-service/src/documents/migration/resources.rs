use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
#[cfg(any(windows, test))]
use vault_core::storage::manifest::Name;
use vault_protocol::ResourceId;

#[cfg(any(windows, test))]
use super::MAX_DIRECTORY_DEPTH;
use super::{Inventory, Item, SourceIdentity};

/// Exact relative file paths and reserved resource IDs from protected policy.
#[derive(Default)]
pub struct ResourceMap {
    paths: BTreeMap<String, ResourceId>,
}

#[cfg(any(windows, test))]
pub(crate) struct MappedDirectory<'a> {
    pub path: &'a str,
    pub depth: usize,
    pub grants: FolderGrantScope,
}

#[derive(Debug, Eq, PartialEq)]
pub enum FolderGrantScope {
    Direct(Vec<[u8; 16]>),
    Navigation(Vec<[u8; 16]>),
}

impl FolderGrantScope {
    pub(crate) fn resources(&self) -> &[[u8; 16]] {
        match self {
            Self::Direct(resources) | Self::Navigation(resources) => resources,
        }
    }

    pub(crate) fn permits(&self, allowed: impl Fn(&[u8; 16]) -> bool) -> bool {
        match self {
            Self::Direct(resources) => !resources.is_empty() && resources.iter().all(allowed),
            Self::Navigation(resources) => resources.iter().any(allowed),
        }
    }
}

impl ResourceMap {
    #[cfg(any(windows, test))]
    pub(crate) fn covers_batch(&self, batch: &[[u8; 16]]) -> bool {
        use std::collections::BTreeSet;

        if batch.is_empty() {
            return false;
        }
        let mut pending: BTreeSet<_> = batch.iter().collect();
        for resource in self.paths.values() {
            pending.remove(&resource.0);
            if pending.is_empty() {
                return true;
            }
        }
        false
    }

    #[cfg(any(windows, test))]
    pub(crate) fn child_batches(&self, parent_path: &str) -> BTreeMap<String, FolderGrantScope> {
        use vault_protocol::folder::MAX_FILES;

        let mut children = BTreeMap::<String, (Vec<[u8; 16]>, Vec<[u8; 16]>)>::new();
        for (path, &resource) in &self.paths {
            let Some((child, remainder)) =
                relative(path, parent_path).and_then(|path| path.split_once('\\'))
            else {
                continue;
            };
            let (direct, descendants) = children.entry(child.to_owned()).or_default();
            if remainder.contains('\\') {
                if direct.is_empty() {
                    descendants.push(resource.0);
                }
            } else if direct.len() <= MAX_FILES {
                descendants.clear();
                direct.push(resource.0);
            }
        }
        children
            .into_iter()
            .filter_map(|(child, (mut direct, descendants))| {
                if direct.is_empty() {
                    return Some((child, FolderGrantScope::Navigation(descendants)));
                }
                direct.sort_unstable();
                (direct.len() <= MAX_FILES && direct.windows(2).all(|pair| pair[0] < pair[1]))
                    .then_some((child, FolderGrantScope::Direct(direct)))
            })
            .collect()
    }

    #[cfg(any(windows, test))]
    pub(crate) fn parent_anchor(
        &self,
        source: ResourceId,
        current_depth: usize,
    ) -> Option<Option<ResourceId>> {
        let current = self.source_directory(source, current_depth)?;
        if current.is_empty() {
            return None;
        }
        let target = parent(current);
        if target.is_empty() {
            return Some(None);
        }
        let (_, anchor) = self
            .paths
            .iter()
            .find(|(path, _)| parent(path) == target)
            .or_else(|| {
                self.paths
                    .iter()
                    .find(|(path, _)| relative(path, target).is_some())
            })?;
        Some(Some(*anchor))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn child_anchor(
        &self,
        source: ResourceId,
        current_depth: usize,
        name: &str,
    ) -> Option<ResourceId> {
        let current = self.source_directory(source, current_depth)?;
        let mut matches = self.paths.iter().filter_map(|(path, &anchor)| {
            let (child, remainder) = relative(path, current)?.split_once('\\')?;
            (child == name).then_some((remainder, anchor))
        });
        let first = matches.next()?;
        if !first.0.contains('\\') {
            return Some(first.1);
        }
        matches
            .find(|(tail, _)| !tail.contains('\\'))
            .map(|(_, anchor)| anchor)
            .or(Some(first.1))
    }

    #[cfg(any(windows, test))]
    fn source_directory(&self, source: ResourceId, current_depth: usize) -> Option<&str> {
        ancestor(parent(self.mapped_path(source)?), current_depth)
    }

    #[cfg(any(windows, test))]
    fn mapped_path(&self, source: ResourceId) -> Option<&str> {
        let mut candidates = self
            .paths
            .iter()
            .filter(|(_, resource)| **resource == source);
        let (path, _) = candidates.next()?;
        candidates.next().is_none().then_some(path.as_str())
    }

    #[cfg(windows)]
    pub(crate) fn backing_depth(&self, source: ResourceId) -> Option<usize> {
        Some(
            parent(self.mapped_path(source)?)
                .split_terminator('\\')
                .count(),
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn directory_resources(
        &self,
        anchor: Option<ResourceId>,
        requested_depth: Option<usize>,
    ) -> Option<MappedDirectory<'_>> {
        use vault_protocol::folder::MAX_FILES;
        let directory = match (anchor, requested_depth) {
            (Some(anchor), Some(depth)) => self.source_directory(anchor, depth)?,
            (Some(anchor), None) => parent(self.mapped_path(anchor)?),
            (None, None | Some(0)) => "",
            (None, Some(_)) => return None,
        };
        let depth = directory.split_terminator('\\').count();
        let mut resources: Vec<_> = self
            .paths
            .iter()
            .filter(|(path, _)| parent(path) == directory)
            .map(|(_, resource)| resource.0)
            .take(MAX_FILES + 1)
            .collect();
        let grants = if resources.is_empty() {
            let descendants: Vec<_> = self
                .paths
                .iter()
                .filter(|(path, _)| relative(path, directory).is_some())
                .map(|(_, resource)| resource.0)
                .collect();
            if descendants.is_empty() {
                return None;
            }
            FolderGrantScope::Navigation(descendants)
        } else {
            resources.sort_unstable();
            if resources.len() > MAX_FILES || resources.windows(2).any(|pair| pair[0] == pair[1]) {
                return None;
            }
            FolderGrantScope::Direct(resources)
        };
        Some(MappedDirectory {
            path: directory,
            depth,
            grants,
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn insert(&mut self, path: &str, resource: ResourceId) -> Option<()> {
        if path.len() > 4096 || resource.0 == [0; 16] || self.paths.contains_key(path) {
            return None;
        }
        for (depth, name) in path.split('\\').enumerate() {
            if depth > MAX_DIRECTORY_DEPTH
                || vault_protocol::prompt::validate_label(name).is_err()
                || Name::new(name).is_err()
            {
                return None;
            }
        }
        self.paths.insert(path.to_owned(), resource);
        Some(())
    }

    pub(crate) fn checkpoint_binding(&self, approved: [u8; 32]) -> [u8; 32] {
        if self.paths.is_empty() {
            return approved;
        }
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe folder migration resource map v1");
        digest.update(approved);
        for (path, resource) in &self.paths {
            digest.update((path.len() as u32).to_le_bytes());
            digest.update(path.as_bytes());
            digest.update(resource.0);
        }
        digest.finalize().into()
    }

    pub(crate) fn resolve(
        &self,
        inventory: &Inventory,
        approved: [u8; 32],
    ) -> Option<BTreeMap<SourceIdentity, ResourceId>> {
        if !self.paths.is_empty() && inventory.permission_fingerprint != Some(approved) {
            return None;
        }
        self.paths
            .iter()
            .map(|(path, resource)| {
                let mut components = path.split('\\').peekable();
                let mut folder = inventory.root();
                while let Some(name) = components.next() {
                    let index = folder
                        .entries
                        .binary_search_by(|entry| entry.name.as_str().cmp(name))
                        .ok()?;
                    match &folder.entries[index].item {
                        Item::Folder(child) => folder = child,
                        Item::File { identity, .. } if components.peek().is_none() => {
                            return Some((*identity, *resource));
                        }
                        _ => return None,
                    }
                }
                None
            })
            .collect()
    }
}

#[cfg(any(windows, test))]
fn parent(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(parent, _)| parent)
}

#[cfg(any(windows, test))]
fn relative<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    if directory.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(directory)?.strip_prefix('\\')
    }
}

#[cfg(any(windows, test))]
fn ancestor(path: &str, depth: usize) -> Option<&str> {
    if depth == 0 {
        return Some("");
    }
    if let Some((end, _)) = path.match_indices('\\').nth(depth - 1) {
        return Some(&path[..end]);
    }
    (path.split_terminator('\\').count() == depth).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imported_collection_matches_an_explorer_batch_across_directories() {
        let mut map = ResourceMap::default();
        assert!(map.insert("notes", ResourceId([1; 16])).is_some());
        assert!(
            map.insert("Accounts\\report", ResourceId([2; 16]))
                .is_some()
        );
        assert!(
            map.insert("Accounts\\Archive\\record", ResourceId([3; 16]))
                .is_some()
        );
        assert!(map.covers_batch(&[[1; 16], [2; 16]]));
        assert!(map.covers_batch(&[[2; 16], [3; 16]]));
        assert!(!map.covers_batch(&[[1; 16], [4; 16]]));
        assert!(!map.covers_batch(&[]));
    }

    #[test]
    fn root_resources_include_only_the_sorted_mapped_root_files() {
        let mut map = ResourceMap::default();
        assert!(map.directory_resources(None, None).is_none());
        assert!(map.insert("nested\\sample", ResourceId([3; 16])).is_some());
        assert!(
            map.insert("branch\\deeper\\opaque", ResourceId([7; 16]))
                .is_some()
        );
        let branch = map
            .directory_resources(Some(ResourceId([7; 16])), Some(1))
            .unwrap();
        assert_eq!((branch.path, branch.depth), ("branch", 1));
        assert_eq!(branch.grants, FolderGrantScope::Navigation(vec![[7; 16]]));
        assert_eq!(
            map.child_anchor(ResourceId([7; 16]), 1, "deeper"),
            Some(ResourceId([7; 16]))
        );
        let root = map.directory_resources(None, None).unwrap();
        assert_eq!(
            root.grants,
            FolderGrantScope::Navigation(vec![[7; 16], [3; 16]])
        );
        assert!(root.grants.permits(|id| *id == [3; 16]));
        assert!(!root.grants.permits(|id| *id == [9; 16]));
        assert_eq!(root.depth, 0);
        assert!(map.insert("a", ResourceId([2; 16])).is_some());
        assert_eq!(
            map.directory_resources(None, None).unwrap().grants,
            FolderGrantScope::Direct(vec![[2; 16]])
        );
        assert!(map.insert("z", ResourceId([1; 16])).is_some());
        let root = map.directory_resources(None, None).unwrap();
        assert_eq!(
            root.grants,
            FolderGrantScope::Direct(vec![[1; 16], [2; 16]])
        );
        assert!(!root.grants.permits(|id| *id == [2; 16]));
        assert_eq!(root.depth, 0);
        assert_eq!(root.path, "");
        let nested = map
            .directory_resources(Some(ResourceId([3; 16])), None)
            .unwrap();
        assert_eq!(nested.grants, FolderGrantScope::Direct(vec![[3; 16]]));
        assert_eq!(nested.depth, 1);
        assert_eq!(nested.path, "nested");
        assert!(map.insert("nested\\other", ResourceId([4; 16])).is_some());
        assert!(
            map.insert("nested\\child\\sample", ResourceId([5; 16]))
                .is_some()
        );
        let nested = map
            .directory_resources(Some(ResourceId([3; 16])), None)
            .unwrap();
        assert_eq!(
            nested.grants,
            FolderGrantScope::Direct(vec![[3; 16], [4; 16]])
        );
        assert_eq!(nested.depth, 1);
        assert!(
            map.directory_resources(Some(ResourceId([6; 16])), None)
                .is_none()
        );
        assert_eq!(map.parent_anchor(ResourceId([1; 16]), 0), None);
        assert_eq!(map.parent_anchor(ResourceId([3; 16]), 1), Some(None));
        let anchor = map.parent_anchor(ResourceId([5; 16]), 2).unwrap();
        assert_eq!(
            map.directory_resources(anchor, Some(1)).unwrap().grants,
            FolderGrantScope::Direct(vec![[3; 16], [4; 16]])
        );
        assert_eq!(map.parent_anchor(ResourceId([5; 16]), 1), Some(None));
        assert_eq!(map.parent_anchor(ResourceId([5; 16]), 3), None);
        assert_eq!(map.parent_anchor(ResourceId([6; 16]), 1), None);
        assert_eq!(
            map.child_anchor(ResourceId([1; 16]), 0, "nested"),
            Some(ResourceId([4; 16]))
        );
        assert_eq!(
            map.child_anchor(ResourceId([3; 16]), 1, "child"),
            Some(ResourceId([5; 16]))
        );
        assert_eq!(map.child_anchor(ResourceId([3; 16]), 0, "child"), None);
        assert_eq!(map.child_anchor(ResourceId([1; 16]), 0, "child"), None);
        assert_eq!(
            map.child_batches(""),
            BTreeMap::from([
                ("branch".into(), FolderGrantScope::Navigation(vec![[7; 16]])),
                (
                    "nested".into(),
                    FolderGrantScope::Direct(vec![[3; 16], [4; 16]])
                )
            ])
        );
        assert_eq!(
            map.child_batches("nested"),
            BTreeMap::from([("child".into(), FolderGrantScope::Direct(vec![[5; 16]]))])
        );
    }
}
