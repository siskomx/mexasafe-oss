//! Bounded, path-free evidence of committed resource versions used by a session.

use std::collections::VecDeque;

use sha2::{Digest, Sha256};
use vault_core::storage::envelope::CollectionIdentity;
use vault_protocol::{ResourceId, SessionId, VersionId};

const MAX_VERSIONS: usize = 64;

#[derive(Default)]
struct Versions {
    values: VecDeque<[u8; 32]>,
    dropped: u32,
}

impl Versions {
    fn record(&mut self, value: [u8; 32]) {
        if let Some(index) = self.values.iter().position(|stored| *stored == value) {
            self.values.remove(index);
        } else if self.values.len() == MAX_VERSIONS {
            self.values.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.values.push_back(value);
    }

    fn append(&self, report: &mut String) {
        use std::fmt::Write;
        for (index, value) in self.values.iter().enumerate() {
            if index != 0 {
                report.push(',');
            }
            for byte in value {
                let _ = write!(report, "{byte:02x}");
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ResourceProvenance {
    reads: Versions,
    changed: Versions,
    created: Versions,
    largest_observed_file: u64,
}

pub(super) fn fingerprint(
    collection: CollectionIdentity,
    directory: [u8; 16],
    resource: ResourceId,
    version: VersionId,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"mexasafe-workspace-resource-version-v1");
    digest.update(collection.vault.0);
    digest.update(collection.collection);
    digest.update(collection.key_id);
    digest.update(directory);
    digest.update(resource.0);
    digest.update(version.0);
    digest.finalize().into()
}

impl ResourceProvenance {
    pub(super) fn observe_file_size(&mut self, length: u64) {
        self.largest_observed_file = self.largest_observed_file.max(length);
    }

    pub(super) fn requirements_report(
        &self,
        session: SessionId,
        provider: &str,
        stream_limit: u64,
    ) -> String {
        format!(
            "session={:032x} workspace_provider={provider} stream_limit={stream_limit} observed_file_bytes={}",
            u128::from_be_bytes(session.0),
            self.largest_observed_file,
        )
    }

    pub(super) fn read(&mut self, revision: [u8; 32]) {
        self.reads.record(revision);
    }

    pub(super) fn commit(&mut self, previous: Option<[u8; 32]>, current: [u8; 32]) {
        match previous {
            Some(previous) if previous != current => self.changed.record(current),
            None => self.created.record(current),
            _ => {}
        }
    }

    pub(super) fn report(&self, session: SessionId, provider: &str, folder_edit: bool) -> String {
        let mut report = format!(
            "session={:032x} workspace_provider={provider} folder_edit={} read_versions=",
            u128::from_be_bytes(session.0),
            u8::from(folder_edit)
        );
        self.reads.append(&mut report);
        report.push_str(" changed_versions=");
        self.changed.append(&mut report);
        report.push_str(" created_versions=");
        self.created.append(&mut report);
        report.push_str(&format!(
            " reads_dropped={} changes_dropped={} creations_dropped={}",
            self.reads.dropped, self.changed.dropped, self.created.dropped
        ));
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::VaultId;

    #[test]
    fn revision_fingerprints_bind_the_resource_and_approved_collection_scope() {
        let scope = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let expected = fingerprint(scope, [4; 16], ResourceId([5; 16]), VersionId([6; 16]));
        for collection in [
            CollectionIdentity {
                vault: VaultId([9; 16]),
                ..scope
            },
            CollectionIdentity {
                collection: [9; 16],
                ..scope
            },
            CollectionIdentity {
                key_id: [9; 16],
                ..scope
            },
        ] {
            assert_ne!(
                expected,
                fingerprint(collection, [4; 16], ResourceId([5; 16]), VersionId([6; 16]))
            );
        }
        assert_ne!(
            expected,
            fingerprint(scope, [9; 16], ResourceId([5; 16]), VersionId([6; 16]))
        );
        assert_ne!(
            expected,
            fingerprint(scope, [4; 16], ResourceId([9; 16]), VersionId([6; 16]))
        );
        assert_ne!(
            expected,
            fingerprint(scope, [4; 16], ResourceId([5; 16]), VersionId([9; 16]))
        );
    }

    #[test]
    fn unchanged_commits_are_not_changes_and_recent_versions_remain_bounded() {
        let mut observed = ResourceProvenance::default();
        observed.commit(Some([1; 32]), [1; 32]);
        observed.commit(Some([1; 32]), [2; 32]);
        observed.commit(None, [3; 32]);
        for index in 0..MAX_VERSIONS as u8 + 1 {
            observed.read([index; 32]);
        }
        observed.read([1; 32]);
        assert_eq!(observed.reads.values.len(), MAX_VERSIONS);
        assert_eq!(observed.reads.dropped, 1);
        assert_eq!(observed.reads.values.back(), Some(&[1; 32]));
        assert_eq!(
            observed.changed.values.iter().copied().collect::<Vec<_>>(),
            [[2; 32]]
        );
        assert_eq!(
            observed.created.values.iter().copied().collect::<Vec<_>>(),
            [[3; 32]]
        );
        for index in 0..MAX_VERSIONS as u8 + 1 {
            observed.commit(Some([255; 32]), [index; 32]);
            observed.commit(None, [index; 32]);
        }
        assert_eq!(observed.changed.values.len(), MAX_VERSIONS);
        assert_eq!(observed.created.values.len(), MAX_VERSIONS);
        assert!(observed.report(SessionId([7; 16]), "dokany", true).len() * 2 < 30_000);
    }
}
