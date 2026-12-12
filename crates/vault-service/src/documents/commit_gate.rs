//! Measure collection writes across flushes and hold the next large change.

use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    manifest::Target,
    sqlite::{self, VersionWrite},
};
use vault_protocol::{ResourceId, prompt::document_change::CollectionChangeSummary};
use zeroize::Zeroizing;

use super::{DocumentError, EditRequest, Head, WorkspaceCompanion};

const MAX_UNREVIEWED_EXISTING_FILES: usize = 4;
const MAX_UNREVIEWED_SIGNATURE_CHANGES: u32 = 1;
const SAMPLE_BYTES: usize = 4096;

#[derive(Clone, Copy, Default)]
pub(super) struct FileChange {
    pub(super) rewritten: bool,
    pub(super) renamed: bool,
    pub(super) removed: bool,
    pub(super) signature_changed: bool,
    pub(super) newly_encrypted: bool,
}

impl FileChange {
    pub(super) fn record_content(&mut self, before: &ContentProbe, after: &ContentProbe) {
        self.rewritten = before.digest() != after.digest();
        self.signature_changed = signature(&before.prefix) != signature(&after.prefix);
        self.newly_encrypted = looks_encrypted(&after.prefix) && !looks_encrypted(&before.prefix);
    }
}

#[derive(Default)]
pub(super) struct ContentProbe {
    digest: Sha256,
    prefix: Zeroizing<Vec<u8>>,
}

impl ContentProbe {
    fn digest(&self) -> [u8; 32] {
        self.digest.clone().finalize().into()
    }

    pub(super) fn record(&mut self, buffer: &[u8]) {
        self.digest.update(buffer);
        let count = buffer.len().min(SAMPLE_BYTES - self.prefix.len());
        self.prefix.extend_from_slice(&buffer[..count]);
    }

    pub(super) fn capture(
        write: &VersionWrite<'_>,
        key: &CollectionKey,
        target: &Target,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<Self, sqlite::Error> {
        let mut sink = ProbeSink {
            probe: Self::default(),
            check,
        };
        write.read_object(key, target, &mut sink)?;
        Ok(sink.probe)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeldCollectionChange {
    pub summary: CollectionChangeSummary,
    pub(crate) collection: CollectionIdentity,
    pub(crate) base: Head,
    pub(crate) fingerprint: [u8; 32],
}

pub(super) struct CandidateFingerprint {
    hash: Sha256,
    collection: CollectionIdentity,
    base: Head,
}

impl CandidateFingerprint {
    pub(super) fn new(
        collection: CollectionIdentity,
        head: Head,
        request: &EditRequest<'_>,
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"Mexasafe collection save candidate v1\0");
        hash.update(head.sequence.to_le_bytes());
        hash.update(head.root.directory);
        hash.update(head.root.revision);
        hash.update(request.target.session.0);
        hash.update(collection.vault.0);
        hash.update(collection.collection);
        hash.update(collection.key_id);
        hash.update(request.target.resource.0);
        hash.update(request.expected_version.0);
        hash.update((request.directories.len() as u64).to_le_bytes());
        for directory in request.directories {
            hash.update(directory);
        }
        Self {
            hash,
            collection,
            base: head,
        }
    }

    pub(super) fn primary(&mut self, length: u64, probe: &ContentProbe) {
        self.hash.update([1]);
        self.record_content(length, probe);
    }

    pub(super) fn primary_last_write_time(&mut self, time: super::LastWriteTime) {
        self.hash.update([5]);
        self.hash.update(time.ticks().to_le_bytes());
    }

    pub(super) fn companion(
        &mut self,
        companion: &WorkspaceCompanion<'_>,
        destination: Option<[u8; 16]>,
        probe: Option<&ContentProbe>,
    ) {
        self.hash.update([2, u8::from(companion.version.is_some())]);
        if let Some(previous) = companion.version {
            self.hash.update(previous.resource.0);
            self.hash.update(previous.version.0);
            self.hash.update(previous.directory);
        }
        for component in [companion.previous_parent, companion.name] {
            self.hash.update((component.len() as u64).to_le_bytes());
            self.hash.update(component.as_bytes());
        }
        self.hash.update([u8::from(destination.is_some())]);
        if let Some(destination) = destination {
            self.hash.update(destination);
        }
        self.hash.update([u8::from(probe.is_some())]);
        if let Some(probe) = probe {
            self.record_content(companion.length, probe);
        }
        if let Some(time) = companion.last_write_time {
            self.hash.update([4]);
            self.hash.update(time.ticks().to_le_bytes());
        }
    }

    pub(super) fn directory(&mut self, directory: &super::WorkspaceDirectory<'_>) {
        self.hash.update([if directory.remove { 5 } else { 3 }]);
        self.hash.update(directory.parent);
        self.hash.update(directory.directory);
        self.hash
            .update((directory.path.len() as u64).to_le_bytes());
        self.hash.update(directory.path.as_bytes());
    }

    fn record_content(&mut self, length: u64, probe: &ContentProbe) {
        self.hash.update(length.to_le_bytes());
        self.hash.update(probe.digest());
    }
}

struct ProbeSink<F> {
    probe: ContentProbe,
    check: F,
}

impl<F: FnMut() -> io::Result<()>> Write for ProbeSink<F> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        (self.check)()?;
        self.probe.record(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        (self.check)()
    }
}

fn signature(bytes: &[u8]) -> Option<&'static [u8]> {
    const SIGNATURES: &[&[u8]] = &[
        b"%PDF-",
        b"PK\x03\x04",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"SQLite format 3\0",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"\x1f\x8b",
    ];
    SIGNATURES
        .iter()
        .copied()
        .find(|prefix| bytes.starts_with(prefix))
}

fn looks_encrypted(bytes: &[u8]) -> bool {
    if bytes.len() < 512 || signature(bytes).is_some() {
        return false;
    }
    let mut counts = [0_u16; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let length = bytes.len() as f64;
    let entropy = counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let probability = f64::from(count) / length;
            -probability * probability.log2()
        })
        .sum::<f64>();
    entropy >= 7.5
}

#[derive(Default)]
pub(super) struct CommitGate {
    committed: BTreeMap<ResourceId, FileChange>,
    held: Option<HeldCollectionChange>,
}

impl CommitGate {
    pub(super) fn pending(&self) -> Option<HeldCollectionChange> {
        self.held
    }

    pub(super) fn require_write(&self) -> Result<(), DocumentError> {
        match self.held {
            Some(held) => Err(DocumentError::BulkReviewRequired(Box::new(held))),
            None => Ok(()),
        }
    }

    pub(super) fn review(
        &mut self,
        changes: Vec<(ResourceId, FileChange)>,
        fingerprint: CandidateFingerprint,
    ) -> Result<BTreeMap<ResourceId, FileChange>, DocumentError> {
        let CandidateFingerprint {
            hash,
            collection,
            base,
        } = fingerprint;
        let fingerprint: [u8; 32] = hash.finalize().into();
        if let Some(held) = self.held {
            return if held.fingerprint == fingerprint {
                Ok(BTreeMap::new())
            } else {
                Err(DocumentError::StaleVersion)
            };
        }
        let mut proposed = self.committed.clone();
        for (id, change) in changes {
            if !(change.rewritten
                || change.renamed
                || change.removed
                || change.signature_changed
                || change.newly_encrypted)
            {
                continue;
            }
            let total = proposed.entry(id).or_default();
            total.rewritten |= change.rewritten;
            total.renamed |= change.renamed;
            total.removed |= change.removed;
            total.signature_changed |= change.signature_changed;
            total.newly_encrypted |= change.newly_encrypted;
        }
        let summary =
            proposed
                .values()
                .fold(CollectionChangeSummary::default(), |mut summary, change| {
                    summary.rewritten += u32::from(change.rewritten);
                    summary.renamed += u32::from(change.renamed);
                    summary.removed += u32::from(change.removed);
                    summary.signature_changes += u32::from(change.signature_changed);
                    summary.newly_encrypted += u32::from(change.newly_encrypted);
                    summary
                });
        if proposed.len() > MAX_UNREVIEWED_EXISTING_FILES
            || summary.signature_changes > MAX_UNREVIEWED_SIGNATURE_CHANGES
            || summary.newly_encrypted > 0
        {
            let held = HeldCollectionChange {
                summary,
                collection,
                base,
                fingerprint,
            };
            self.held = Some(held);
            return Err(DocumentError::BulkReviewRequired(Box::new(held)));
        }
        Ok(proposed)
    }

    pub(super) fn committed(&mut self, changes: BTreeMap<ResourceId, FileChange>) {
        self.held = None;
        self.committed = changes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::DocumentTarget;
    use vault_core::storage::manifest::ManifestId;
    use vault_protocol::{SessionId, VaultId, VersionId};

    #[test]
    fn held_fingerprint_binds_full_content_route_and_root() {
        let initial = Head {
            sequence: 1,
            root: ManifestId {
                directory: [1; 16],
                revision: [2; 16],
            },
        };
        let request = EditRequest {
            target: DocumentTarget {
                session: SessionId([3; 16]),
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
            },
            directories: &[[6; 16]],
            expected_version: VersionId([7; 16]),
            length: 0,
        };
        let held = |head, path, last_byte, last_write_time| {
            let mut probe = ContentProbe::default();
            probe.record(&[0; SAMPLE_BYTES]);
            probe.record(&[last_byte]);
            let mut candidate = CandidateFingerprint::new(
                CollectionIdentity {
                    vault: request.target.vault,
                    collection: [8; 16],
                    key_id: [9; 16],
                },
                head,
                &request,
            );
            candidate.companion(
                &WorkspaceCompanion {
                    name: path,
                    version: None,
                    previous_parent: "",
                    expected_directory: Some([6; 16]),
                    length: SAMPLE_BYTES as u64 + 1,
                    source: None,
                    last_write_time,
                },
                Some([6; 16]),
                Some(&probe),
            );
            let mut gate = CommitGate::default();
            assert!(matches!(
                gate.review(
                    vec![(
                        request.target.resource,
                        FileChange {
                            rewritten: true,
                            newly_encrypted: true,
                            ..Default::default()
                        }
                    )],
                    candidate,
                ),
                Err(DocumentError::BulkReviewRequired(_))
            ));
            gate.held.unwrap().fingerprint
        };
        let exact = held(initial, "Sub\\Fixture.dat", 1, None);
        assert_eq!(exact, held(initial, "Sub\\Fixture.dat", 1, None));
        assert_ne!(exact, held(initial, "Sub\\Fixture.dat", 2, None));
        assert_ne!(exact, held(initial, "Sub\\Moved.dat", 1, None));
        assert_ne!(
            exact,
            held(
                initial,
                "Sub\\Fixture.dat",
                1,
                crate::documents::LastWriteTime::from_ticks(100)
            )
        );
        assert_ne!(
            exact,
            held(
                Head {
                    sequence: 2,
                    ..initial
                },
                "Sub\\Fixture.dat",
                1,
                None,
            )
        );
    }
}
