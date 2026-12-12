//! Bounded reuse of authenticated, immutable collection directory metadata.

use std::{collections::VecDeque, sync::Arc};

use vault_core::storage::manifest::{Entry, ManifestId};
use zeroize::Zeroizing;

const MAX_DIRECTORIES: usize = 16;

#[derive(Default)]
pub(super) struct DirectoryCache {
    rows: VecDeque<(ManifestId, Zeroizing<String>, Arc<[Entry]>)>,
}

impl DirectoryCache {
    pub(super) fn get(&mut self, root: ManifestId, parent: &str) -> Option<Arc<[Entry]>> {
        let index = self.rows.iter().position(|(id, path, _)| {
            *id == root
                && path
                    .chars()
                    .flat_map(char::to_uppercase)
                    .eq(parent.chars().flat_map(char::to_uppercase))
        })?;
        let row = self.rows.remove(index)?;
        let entries = Arc::clone(&row.2);
        self.rows.push_back(row);
        Some(entries)
    }

    pub(super) fn insert(&mut self, root: ManifestId, parent: &str, entries: Arc<[Entry]>) {
        if self.rows.len() == MAX_DIRECTORIES {
            self.rows.pop_front();
        }
        self.rows
            .push_back((root, Zeroizing::new(parent.to_owned()), entries));
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_cache_bounds_metadata_and_matches_the_exact_root() {
        let root = ManifestId {
            directory: [1; 16],
            revision: [2; 16],
        };
        let mut cache = DirectoryCache::default();
        let rows: Arc<[Entry]> = Arc::from([]);
        cache.insert(root, "Σ", Arc::clone(&rows));
        assert!(Arc::ptr_eq(&cache.get(root, "ς").unwrap(), &rows));
        assert!(
            cache
                .get(
                    ManifestId {
                        revision: [3; 16],
                        ..root
                    },
                    "Σ"
                )
                .is_none()
        );
        for index in 0..MAX_DIRECTORIES {
            cache.insert(root, &index.to_string(), Arc::clone(&rows));
        }
        assert_eq!(cache.rows.len(), MAX_DIRECTORIES);
        assert!(cache.get(root, "Σ").is_none());
        cache.clear();
        assert!(cache.get(root, "0").is_none());
    }
}
