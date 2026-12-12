//! Encode the exact set selected by an independently retained vault checkpoint.

use std::{
    io::Read,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::{
        CollectionIdentity, ENVELOPE_BYTES,
        backup_seal::{ARCHIVE_TAG_BYTES, BackupSealKey},
    },
    manifest::ManifestId,
    sqlite::Head,
};
use vault_protocol::{ResourceId, VaultId};

use super::{Checkpoint, Error, MAX_COLLECTIONS, backup, scope_id, server_backup};

pub(super) const MANIFEST: &str = "vault.manifest";
const SQLITE_FORMAT: [u8; 8] = *b"MXVBK\0\x01\0";
const MIXED_FORMAT: [u8; 8] = *b"MXVBK\0\x02\0";
/// ADR 0817: keyless collection copies, a sealed ledger key and a trailing
/// archive authentication tag.
const SEALED_FORMAT: [u8; 8] = *b"MXVBK\0\x03\0";
const SEALED_ENTRY_BYTES: usize = 16 + 16 + 8 + 32;
const PREFIX_BYTES: usize = 8 + 16 + 16 + 32;
const SQLITE_BYTES: usize = 16 + 16 + 8 + 16 + 16 + 32;
const POSTGRES_BYTES: usize = 16 + 16 + 16 + 32 + 32 + ENVELOPE_BYTES;
const MAX_MANIFEST_BYTES: usize = PREFIX_BYTES + MAX_COLLECTIONS * (1 + POSTGRES_BYTES);
const SQLITE: u8 = 1;
const POSTGRES: u8 = 2;

pub(super) struct VaultManifest {
    pub ledger: backup::Checkpoint,
    pub collections: Vec<CollectionCheckpoint>,
    pub bytes: Vec<u8>,
    pub sealed: bool,
}

pub(super) struct CollectionCheckpoint {
    pub scope: CollectionIdentity,
    pub component: Component,
}

pub(super) enum Component {
    Sqlite {
        head: Head,
        manifest: [u8; 32],
    },
    Postgres {
        binding: server_backup::Binding,
        checkpoint: server_backup::Checkpoint,
        envelope: [u8; ENVELOPE_BYTES],
    },
    /// A store copied without its key; restore unwraps the key from the
    /// restored ledger's recovery record.
    Sealed {
        length: u64,
        digest: [u8; 32],
    },
}

impl VaultManifest {
    pub fn encode(
        vault: VaultId,
        ledger: backup::Checkpoint,
        mut entries: Vec<CollectionCheckpoint>,
    ) -> Vec<u8> {
        entries.sort_unstable_by_key(|entry| scope_id(entry.scope));
        let mixed = entries
            .iter()
            .any(|entry| matches!(entry.component, Component::Postgres { .. }));
        let mut bytes = Vec::with_capacity(PREFIX_BYTES + SQLITE_BYTES * entries.len());
        bytes.extend(if mixed { MIXED_FORMAT } else { SQLITE_FORMAT });
        bytes.extend(vault.0);
        bytes.extend(ledger.id);
        bytes.extend(ledger.manifest_sha256);
        for entry in entries {
            if mixed {
                bytes.push(match entry.component {
                    Component::Sqlite { .. } => SQLITE,
                    Component::Postgres { .. } => POSTGRES,
                    Component::Sealed { .. } => unreachable!("sealed archives use encode_sealed"),
                });
            }
            bytes.extend(entry.scope.collection);
            bytes.extend(entry.scope.key_id);
            match entry.component {
                Component::Sqlite { head, manifest } => {
                    bytes.extend(head.sequence.to_le_bytes());
                    bytes.extend(head.root.directory);
                    bytes.extend(head.root.revision);
                    bytes.extend(manifest);
                }
                Component::Postgres {
                    binding,
                    checkpoint,
                    envelope,
                } => {
                    bytes.extend(binding.resource.0);
                    bytes.extend(binding.destination);
                    bytes.extend(checkpoint.0);
                    bytes.extend(envelope);
                }
                Component::Sealed { .. } => unreachable!("sealed archives use encode_sealed"),
            }
        }
        bytes
    }

    /// Encode an ADR 0817 archive and append its authentication tag.
    pub fn encode_sealed(
        vault: VaultId,
        ledger: backup::Checkpoint,
        mut entries: Vec<(CollectionIdentity, u64, [u8; 32])>,
        seal: &BackupSealKey,
    ) -> Result<Vec<u8>, Error> {
        entries.sort_unstable_by_key(|entry| scope_id(entry.0));
        let mut bytes = Vec::with_capacity(
            PREFIX_BYTES + SEALED_ENTRY_BYTES * entries.len() + ARCHIVE_TAG_BYTES,
        );
        bytes.extend(SEALED_FORMAT);
        bytes.extend(vault.0);
        bytes.extend(ledger.id);
        bytes.extend(ledger.manifest_sha256);
        for (scope, length, digest) in entries {
            bytes.extend(scope.collection);
            bytes.extend(scope.key_id);
            bytes.extend(length.to_le_bytes());
            bytes.extend(digest);
        }
        let tag = seal.tag_archive(vault, &bytes).map_err(Error::Envelope)?;
        bytes.extend(tag);
        Ok(bytes)
    }

    /// A sealed archive is trusted only with a tag from the configured
    /// service: its public key alone can seal a ledger key.
    pub fn check_seal(&self, vault: VaultId, seal: &BackupSealKey) -> Result<(), Error> {
        if !self.sealed {
            return Ok(());
        }
        let (body, tag) = self.bytes.split_at(self.bytes.len() - ARCHIVE_TAG_BYTES);
        seal.check_archive(vault, body, tag)
            .map_err(|_| Error::WrongCheckpoint)
    }

    pub fn has_postgres(&self) -> bool {
        self.collections
            .iter()
            .any(|entry| matches!(entry.component, Component::Postgres { .. }))
    }
}

pub(super) fn read_manifest(
    directory: &Path,
    vault: VaultId,
    expected: Checkpoint,
) -> Result<VaultManifest, Error> {
    let mut bytes = Vec::new();
    backup::open_regular(&directory.join(MANIFEST))?
        .take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if !(PREFIX_BYTES..=MAX_MANIFEST_BYTES).contains(&bytes.len()) || bytes[8..24] != vault.0 {
        return Err(Error::InvalidManifest);
    }
    let format: [u8; 8] = bytes[..8].try_into().unwrap();
    let (mixed, sealed) = match format {
        SQLITE_FORMAT => (false, false),
        MIXED_FORMAT => (true, false),
        SEALED_FORMAT => (false, true),
        _ => return Err(Error::InvalidManifest),
    };
    if Sha256::digest(&bytes)[..] != expected.0 {
        return Err(Error::WrongCheckpoint);
    }
    let end = if sealed {
        bytes
            .len()
            .checked_sub(ARCHIVE_TAG_BYTES)
            .filter(|&end| end >= PREFIX_BYTES)
            .ok_or(Error::InvalidManifest)?
    } else {
        bytes.len()
    };
    let ledger = backup::Checkpoint {
        id: bytes[24..40].try_into().unwrap(),
        manifest_sha256: bytes[40..PREFIX_BYTES].try_into().unwrap(),
    };
    let mut collections = Vec::new();
    let mut previous = None;
    let mut has_postgres = false;
    let mut remaining = &bytes[PREFIX_BYTES..end];
    while !remaining.is_empty() {
        if collections.len() == MAX_COLLECTIONS {
            return Err(Error::InvalidManifest);
        }
        let tag = if mixed {
            take::<1>(&mut remaining)?[0]
        } else {
            SQLITE
        };
        let scope = CollectionIdentity {
            vault,
            collection: take(&mut remaining)?,
            key_id: take(&mut remaining)?,
        };
        let order = scope_id(scope);
        if previous.is_some_and(|previous| previous >= order) {
            return Err(Error::InvalidManifest);
        }
        previous = Some(order);
        let component = match tag {
            _ if sealed => {
                let length = u64::from_le_bytes(take(&mut remaining)?);
                if length == 0 {
                    return Err(Error::InvalidManifest);
                }
                Component::Sealed {
                    length,
                    digest: take(&mut remaining)?,
                }
            }
            SQLITE => Component::Sqlite {
                head: Head {
                    sequence: u64::from_le_bytes(take(&mut remaining)?),
                    root: ManifestId {
                        directory: take(&mut remaining)?,
                        revision: take(&mut remaining)?,
                    },
                },
                manifest: take(&mut remaining)?,
            },
            POSTGRES => {
                let resource = ResourceId(take(&mut remaining)?);
                let destination = take(&mut remaining)?;
                let checkpoint = server_backup::Checkpoint(take(&mut remaining)?);
                let envelope = take(&mut remaining)?;
                if resource.0 == [0; 16]
                    || destination == [0; 32]
                    || scope.collection == [0; 16]
                    || scope.key_id == [0; 16]
                {
                    return Err(Error::InvalidManifest);
                }
                has_postgres = true;
                Component::Postgres {
                    binding: server_backup::Binding {
                        collection: scope,
                        resource,
                        destination,
                    },
                    checkpoint,
                    envelope,
                }
            }
            _ => return Err(Error::InvalidManifest),
        };
        collections.push(CollectionCheckpoint { scope, component });
    }
    if mixed && !has_postgres {
        return Err(Error::InvalidManifest);
    }
    Ok(VaultManifest {
        ledger,
        collections,
        bytes,
        sealed,
    })
}

fn take<const N: usize>(remaining: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = remaining
        .split_first_chunk()
        .ok_or(Error::InvalidManifest)?;
    *remaining = rest;
    Ok(*value)
}

pub(super) fn server_path(parent: &Path, scope: CollectionIdentity) -> PathBuf {
    parent.join(format!(
        "postgres-{:032x}-{:032x}.snapshot",
        u128::from_be_bytes(scope.collection),
        u128::from_be_bytes(scope.key_id),
    ))
}
