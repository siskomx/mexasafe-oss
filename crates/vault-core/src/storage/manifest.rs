//! Authenticated immutable directory snapshots. The caller selects the expected
//! revision from a trusted commit record and uses opaque IDs to address blobs.

use std::{
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

use chacha20poly1305::AeadInOut;
use vault_protocol::ResourceId;
use zeroize::Zeroizing;

use super::{
    envelope::{CollectionKey, ENVELOPE_BYTES, collection_context},
    object::{MAX_OBJECT_BYTES, VersionId},
};

const HEADER: [u8; 8] = *b"MXMAN\0\x01\0";
const PREFIX_BYTES: usize = HEADER.len() + 24;
const TAG_BYTES: usize = 16;
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_NAME_BYTES: usize = 255;
const MAX_ENTRY_BYTES: usize = 2 + MAX_NAME_BYTES + 1 + 16 + 16 + 8 + ENVELOPE_BYTES + 16;
const MAX_PAYLOAD_BYTES: usize = 4 + MAX_ENTRIES * MAX_ENTRY_BYTES;
pub const MAX_MANIFEST_BYTES: usize = PREFIX_BYTES + MAX_PAYLOAD_BYTES + TAG_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestId {
    pub directory: [u8; 16],
    /// Fresh opaque ID for each candidate revision, including retry attempts.
    pub revision: [u8; 16],
}

/// Logical metadata label. Never pass it as a path to the backing store.
#[derive(Clone, PartialEq, Eq)]
pub struct Name(Zeroizing<String>);

impl Name {
    pub fn new(label: &str) -> Result<Self, Error> {
        if label.is_empty()
            || label.len() > MAX_NAME_BYTES
            || label.ends_with(['.', ' '])
            || label.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            })
        {
            return Err(Error::InvalidName);
        }
        Ok(Self(Zeroizing::new(label.to_owned())))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn matches_case_insensitively(&self, label: &str) -> bool {
        self.as_str()
            .chars()
            .flat_map(char::to_uppercase)
            .eq(label.chars().flat_map(char::to_uppercase))
    }
}

#[derive(PartialEq, Eq, Clone)]
pub struct Entry {
    pub name: Name,
    pub target: Target,
}

/// An explicit Windows last-write time in 100 ns ticks since 1601 UTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LastWriteTime(NonZeroU64);

impl LastWriteTime {
    pub fn from_ticks(ticks: u64) -> Option<Self> {
        (ticks <= i64::MAX as u64).then_some(())?;
        NonZeroU64::new(ticks).map(Self)
    }

    pub fn ticks(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Target {
    Directory(ManifestId),
    File {
        object: ResourceId,
        version: VersionId,
        length: u64,
        key_envelope: [u8; ENVELOPE_BYTES],
        /// Vault clock when the immutable version was created. Legacy versions have no date.
        created_at: Option<NonZeroU64>,
        /// Application-set modification time. Independent of version provenance.
        last_write_time: Option<LastWriteTime>,
    },
}

#[derive(Clone, Copy)]
pub enum EntryKind {
    Directory,
    File,
    DatedFile,
    FileWithLastWriteTime,
}

pub(super) fn version_creation_time() -> Option<NonZeroU64> {
    NonZeroU64::new(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

/// Exact logical ciphertext charge for an encoded directory snapshot.
pub fn sealed_length<'a>(
    entries: impl IntoIterator<Item = (&'a Name, EntryKind)>,
) -> Result<u64, Error> {
    let mut bytes = PREFIX_BYTES + TAG_BYTES + 4;
    for (index, (name, kind)) in entries.into_iter().enumerate() {
        if index >= MAX_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        let target = match kind {
            EntryKind::Directory => 1 + 16 + 16,
            EntryKind::File => 1 + 16 + 16 + 8 + ENVELOPE_BYTES,
            EntryKind::DatedFile => 1 + 16 + 16 + 8 + ENVELOPE_BYTES + 8,
            EntryKind::FileWithLastWriteTime => 1 + 16 + 16 + 8 + ENVELOPE_BYTES + 16,
        };
        bytes += 2 + name.as_str().len() + target;
    }
    Ok(bytes as u64)
}

#[derive(Debug)]
pub enum Error {
    InvalidEncoding,
    InvalidName,
    InvalidOrder,
    LimitExceeded,
    Authentication,
    Entropy(getrandom::Error),
}

/// Encode entries in strictly increasing bytewise name order. The directory
/// service must enforce any additional Windows presentation rules.
pub fn seal(key: &CollectionKey, id: ManifestId, entries: &[Entry]) -> Result<Vec<u8>, Error> {
    let mut payload = encode(entries)?;
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let tag = key
        .cipher()
        .encrypt_inout_detached(
            &nonce.into(),
            &associated_data(key, id),
            payload.as_mut_slice().into(),
        )
        .map_err(|_| Error::Authentication)?;
    let mut blob = Vec::with_capacity(PREFIX_BYTES + payload.len() + TAG_BYTES);
    blob.extend(HEADER);
    blob.extend(nonce);
    blob.extend_from_slice(&payload);
    blob.extend(tag);
    Ok(blob)
}

/// Verify the entire snapshot before parsing or returning any entries.
pub fn open(key: &CollectionKey, id: ManifestId, blob: &[u8]) -> Result<Vec<Entry>, Error> {
    if blob.len() > MAX_MANIFEST_BYTES {
        return Err(Error::LimitExceeded);
    }
    if blob.len() < PREFIX_BYTES + 4 + TAG_BYTES || blob[..8] != HEADER {
        return Err(Error::InvalidEncoding);
    }
    let mut prefix = &blob[HEADER.len()..PREFIX_BYTES];
    let nonce = take::<24>(&mut prefix)?;
    let tag_start = blob.len() - TAG_BYTES;
    let tag = take::<TAG_BYTES>(&mut &blob[tag_start..])?;
    let mut payload = Zeroizing::new(blob[PREFIX_BYTES..tag_start].to_vec());
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &associated_data(key, id),
            payload.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::Authentication)?;
    decode(&payload)
}

fn associated_data(key: &CollectionKey, id: ManifestId) -> [u8; 88] {
    let mut aad = [0; 88];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..56].copy_from_slice(&collection_context(key.identity()));
    aad[56..72].copy_from_slice(&id.directory);
    aad[72..].copy_from_slice(&id.revision);
    aad
}

fn encode(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if entries.len() > MAX_ENTRIES {
        return Err(Error::LimitExceeded);
    }
    for pair in entries.windows(2) {
        check_order(pair[0].name.as_str(), pair[1].name.as_str())?;
    }
    // Allocate once so growing a plaintext buffer cannot leave freed copies.
    let length = sealed_length(entries.iter().map(|entry| {
        (
            &entry.name,
            match entry.target {
                Target::Directory(_) => EntryKind::Directory,
                Target::File {
                    last_write_time: Some(_),
                    ..
                } => EntryKind::FileWithLastWriteTime,
                Target::File {
                    created_at: Some(_),
                    ..
                } => EntryKind::DatedFile,
                Target::File {
                    created_at: None, ..
                } => EntryKind::File,
            },
        )
    }))? as usize
        - PREFIX_BYTES
        - TAG_BYTES;
    let mut output = Zeroizing::new(Vec::with_capacity(length));
    output.extend((entries.len() as u32).to_le_bytes());
    for entry in entries {
        let name = entry.name.as_str().as_bytes();
        output.extend((name.len() as u16).to_le_bytes());
        output.extend_from_slice(name);
        match &entry.target {
            Target::Directory(id) => {
                output.push(1);
                output.extend(id.directory);
                output.extend(id.revision);
            }
            Target::File {
                object,
                version,
                length,
                key_envelope,
                created_at,
                last_write_time,
            } => {
                if *length > MAX_OBJECT_BYTES {
                    return Err(Error::LimitExceeded);
                }
                output.push(match (created_at, last_write_time) {
                    (_, Some(_)) => 4,
                    (Some(_), None) => 3,
                    (None, None) => 2,
                });
                output.extend(object.0);
                output.extend(version.0);
                output.extend(length.to_le_bytes());
                output.extend_from_slice(key_envelope);
                if created_at.is_some() || last_write_time.is_some() {
                    output.extend(created_at.map_or(0, NonZeroU64::get).to_le_bytes());
                }
                if let Some(last_write_time) = last_write_time {
                    output.extend(last_write_time.ticks().to_le_bytes());
                }
            }
        }
    }
    Ok(output)
}

fn decode(mut input: &[u8]) -> Result<Vec<Entry>, Error> {
    let count = u32::from_le_bytes(take(&mut input)?) as usize;
    if count > MAX_ENTRIES {
        return Err(Error::LimitExceeded);
    }
    // The smallest record is a directory entry with a one-byte name.
    if input.len() < count * (2 + 1 + 1 + 16 + 16) {
        return Err(Error::InvalidEncoding);
    }
    let mut entries = Vec::<Entry>::with_capacity(count);
    for _ in 0..count {
        let name_bytes = u16::from_le_bytes(take(&mut input)?) as usize;
        let (name, rest) = input
            .split_at_checked(name_bytes)
            .ok_or(Error::InvalidEncoding)?;
        input = rest;
        let name = Name::new(std::str::from_utf8(name).map_err(|_| Error::InvalidName)?)?;
        if let Some(previous) = entries.last() {
            check_order(previous.name.as_str(), name.as_str())?;
        }
        let target = match take::<1>(&mut input)?[0] {
            1 => Target::Directory(ManifestId {
                directory: take(&mut input)?,
                revision: take(&mut input)?,
            }),
            tag @ (2..=4) => {
                let object = ResourceId(take(&mut input)?);
                let version = VersionId(take(&mut input)?);
                let length = u64::from_le_bytes(take(&mut input)?);
                if length > MAX_OBJECT_BYTES {
                    return Err(Error::LimitExceeded);
                }
                let key_envelope = take(&mut input)?;
                let created_at = if tag >= 3 {
                    NonZeroU64::new(u64::from_le_bytes(take(&mut input)?))
                } else {
                    None
                };
                if tag == 3 && created_at.is_none() {
                    return Err(Error::InvalidEncoding);
                }
                let last_write_time = if tag == 4 {
                    Some(
                        LastWriteTime::from_ticks(u64::from_le_bytes(take(&mut input)?))
                            .ok_or(Error::InvalidEncoding)?,
                    )
                } else {
                    None
                };
                Target::File {
                    object,
                    version,
                    length,
                    key_envelope,
                    created_at,
                    last_write_time,
                }
            }
            _ => return Err(Error::InvalidEncoding),
        };
        entries.push(Entry { name, target });
    }
    if !input.is_empty() {
        return Err(Error::InvalidEncoding);
    }
    Ok(entries)
}

fn check_order(previous: &str, next: &str) -> Result<(), Error> {
    if previous >= next {
        return Err(Error::InvalidOrder);
    }
    Ok(())
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::InvalidEncoding)?;
    *input = rest;
    Ok(*value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_checks_counts_lengths_tags_and_exact_consumption() {
        assert!(matches!(
            decode(&((MAX_ENTRIES as u32) + 1).to_le_bytes()),
            Err(Error::LimitExceeded)
        ));
        let entry = Entry {
            name: Name::new("x").unwrap(),
            target: Target::Directory(ManifestId {
                directory: [1; 16],
                revision: [2; 16],
            }),
        };
        let mut payload = encode(&[entry]).unwrap();
        for end in 0..payload.len() {
            assert!(matches!(
                decode(&payload[..end]),
                Err(Error::InvalidEncoding)
            ));
        }
        payload[7] = 3;
        assert!(matches!(decode(&payload), Err(Error::InvalidEncoding)));
        payload[7] = 1;
        payload.push(0);
        assert!(matches!(decode(&payload), Err(Error::InvalidEncoding)));
    }

    #[test]
    fn dated_file_encoding_preserves_the_legacy_form_and_charges_the_exact_size() {
        let name = Name::new("report.txt").unwrap();
        let date = NonZeroU64::new(1_738_021_320);
        let make_file = |name, created_at| Entry {
            name,
            target: Target::File {
                object: ResourceId([1; 16]),
                version: VersionId([2; 16]),
                length: 5,
                key_envelope: [3; ENVELOPE_BYTES],
                created_at,
                last_write_time: None,
            },
        };
        for (created_at, kind) in [(None, EntryKind::File), (date, EntryKind::DatedFile)] {
            let entries = [make_file(Name::new(name.as_str()).unwrap(), created_at)];
            let mut payload = encode(&entries).unwrap();
            assert_eq!(
                payload.len() as u64 + (PREFIX_BYTES + TAG_BYTES) as u64,
                sealed_length([(&name, kind)]).unwrap()
            );
            assert!(decode(&payload).unwrap() == entries);
            if created_at.is_some() {
                let timestamp = payload.len() - 8;
                payload[timestamp..].fill(0);
                assert!(matches!(decode(&payload), Err(Error::InvalidEncoding)));
            }
        }
    }

    #[test]
    fn explicit_last_write_time_keeps_creation_time_independent() {
        let last_write_time = LastWriteTime::from_ticks(133_800_000_000_000_007).unwrap();
        for created_at in [NonZeroU64::new(1_738_021_320), None] {
            let entry = Entry {
                name: Name::new("report.txt").unwrap(),
                target: Target::File {
                    object: ResourceId([1; 16]),
                    version: VersionId([2; 16]),
                    length: 5,
                    key_envelope: [3; ENVELOPE_BYTES],
                    created_at,
                    last_write_time: Some(last_write_time),
                },
            };
            let mut payload = encode(std::slice::from_ref(&entry)).unwrap();
            assert_eq!(
                payload.len() as u64 + (PREFIX_BYTES + TAG_BYTES) as u64,
                sealed_length([(&entry.name, EntryKind::FileWithLastWriteTime)]).unwrap()
            );
            assert!(decode(&payload).unwrap() == [entry]);
            let timestamp = payload.len() - 8;
            for invalid in [0, u64::MAX] {
                payload[timestamp..].copy_from_slice(&invalid.to_le_bytes());
                assert!(matches!(decode(&payload), Err(Error::InvalidEncoding)));
            }
        }
    }
}
