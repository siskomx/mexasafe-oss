//! Private collection checkpoint payload. The store authenticates the
//! complete object before the broker applies any decoded changes.

use std::{
    collections::VecDeque,
    io::{self, Cursor, Read, Write},
};

use vault_protocol::{
    ResourceId, VersionId,
    broker::export::{MAX_NAME_UNITS, valid_windows_file_name},
    document::{MAX_LOCATION_COMPONENTS, MAX_NAMED_WORKSPACE_STREAM_BYTES},
};
use zeroize::Zeroizing;

use super::manifest::{LastWriteTime, MAX_ENTRIES, ManifestId};

// Version 1 stored stream lengths as u32 and is still read for recovery.
// Version 2 stores them as u64; version-1 readers reject it by its magic.
const MAGIC_V1: [u8; 8] = *b"MXWCP\0\x01\0";
const MAGIC: [u8; 8] = *b"MXWCP\0\x02\0";
const NO_CONTENT: u64 = u64::MAX;
// Three UTF-8 bytes per UTF-16 unit is sufficient even for non-BMP names.
const MAX_PATH_BYTES: usize = MAX_LOCATION_COMPONENTS * (MAX_NAME_UNITS * 3 + 1);
/// Upper bound used before reading an authenticated checkpoint into scratch.
pub const MAX_INDEX_BYTES: u64 = (64 + MAX_ENTRIES * (3 * MAX_PATH_BYTES + 112)) as u64;
const MAX_CONTENT_BYTES: u64 = 3 * MAX_NAMED_WORKSPACE_STREAM_BYTES;

#[derive(PartialEq, Eq)]
pub struct DraftPath(Zeroizing<String>);

impl DraftPath {
    pub fn new(path: &str) -> io::Result<Self> {
        if path.len() > MAX_PATH_BYTES
            || path.split('\\').count() > MAX_LOCATION_COMPONENTS
            || !path.split('\\').all(valid_windows_file_name)
        {
            return Err(invalid());
        }
        Ok(Self(Zeroizing::new(path.to_owned())))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(PartialEq, Eq)]
pub struct WorkspaceCheckpoint {
    pub approved_root: ManifestId,
    pub primary: Option<PrimaryChange>,
    pub directories: Vec<NewDirectory>,
    pub companions: Vec<CompanionChange>,
}

#[derive(PartialEq, Eq)]
pub struct PrimaryChange {
    pub content_length: Option<u64>,
    pub last_write_time: Option<LastWriteTime>,
}

#[derive(PartialEq, Eq)]
pub struct NewDirectory {
    pub path: DraftPath,
    pub parent: [u8; 16],
    pub directory: [u8; 16],
}

#[derive(PartialEq, Eq)]
pub struct CompanionRevision {
    pub path: DraftPath,
    pub directory: [u8; 16],
    pub resource: ResourceId,
    pub version: VersionId,
}

#[derive(PartialEq, Eq)]
pub enum CompanionChange {
    Write {
        path: DraftPath,
        directory: [u8; 16],
        previous: Option<CompanionRevision>,
        length: u64,
        last_write_time: Option<LastWriteTime>,
    },
    SetLastWriteTime {
        previous: CompanionRevision,
        time: LastWriteTime,
    },
    Remove(CompanionRevision),
}

impl WorkspaceCheckpoint {
    /// The primary content, if present, precedes the companion writes in order.
    pub fn content_lengths(&self) -> impl Iterator<Item = u64> + '_ {
        self.primary
            .as_ref()
            .and_then(|primary| primary.content_length)
            .into_iter()
            .chain(self.companions.iter().filter_map(|change| match change {
                CompanionChange::Write { length, .. } => Some(*length),
                _ => None,
            }))
    }

    pub fn encode<R: Read>(
        &self,
        readers: impl IntoIterator<Item = R>,
    ) -> io::Result<(u64, CheckpointReader<R>)> {
        let content_bytes = self.validate()?;
        let mut count = CountBytes(0);
        self.write_index(&mut count)?;
        let mut index = Zeroizing::new(Vec::new());
        index
            .try_reserve_exact(count.0)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.write_index(&mut *index)?;
        let mut readers = readers.into_iter();
        let mut streams = VecDeque::new();
        for length in self.content_lengths() {
            streams.push_back((readers.next().ok_or_else(invalid)?, length));
        }
        if readers.next().is_some() {
            return Err(invalid());
        }
        Ok((
            count.0 as u64 + content_bytes,
            CheckpointReader {
                index: Cursor::new(index),
                streams,
            },
        ))
    }

    /// Read just the change index. The remaining reader starts at the first
    /// file byte. `object_length` is the authenticated checkpoint size.
    pub fn read_index(input: &mut impl Read, object_length: u64) -> io::Result<Self> {
        let mut input = input.take(object_length);
        let wide = match read_array::<8>(&mut input)? {
            MAGIC => true,
            MAGIC_V1 => false,
            _ => return Err(invalid()),
        };
        let approved_root = ManifestId {
            directory: read_array(&mut input)?,
            revision: read_array(&mut input)?,
        };
        let directory_count = read_count(&mut input)?;
        let companion_count = read_count(&mut input)?;
        let primary_length = read_length(&mut input, wide)?;
        let primary_time = read_time(&mut input)?;
        let primary =
            (primary_length.is_some() || primary_time.is_some()).then_some(PrimaryChange {
                content_length: primary_length,
                last_write_time: primary_time,
            });
        let mut directories = Vec::with_capacity(directory_count);
        for _ in 0..directory_count {
            directories.push(NewDirectory {
                path: read_path(&mut input)?,
                parent: read_array(&mut input)?,
                directory: read_array(&mut input)?,
            });
        }
        let mut companions = Vec::with_capacity(companion_count);
        for _ in 0..companion_count {
            companions.push(read_companion(&mut input, wide)?);
        }
        let index = Self {
            approved_root,
            primary,
            directories,
            companions,
        };
        if index.validate()? != input.limit() {
            return Err(invalid());
        }
        Ok(index)
    }

    fn validate(&self) -> io::Result<u64> {
        if self.directories.len() > MAX_ENTRIES
            || self.companions.len() > MAX_ENTRIES
            || self.approved_root.directory == [0; 16]
            || self.approved_root.revision == [0; 16]
            || self.primary.as_ref().is_some_and(|primary| {
                primary.content_length.is_none() && primary.last_write_time.is_none()
            })
            || self.directories.iter().any(|directory| {
                directory.parent == [0; 16]
                    || directory.directory == [0; 16]
                    || directory.parent == directory.directory
            })
            || self
                .companions
                .iter()
                .any(|change| !change.valid_identities())
        {
            return Err(invalid());
        }
        let mut total = 0_u64;
        for length in self.content_lengths() {
            if length > MAX_NAMED_WORKSPACE_STREAM_BYTES {
                return Err(invalid());
            }
            total = total.checked_add(length).ok_or_else(invalid)?;
        }
        if total > MAX_CONTENT_BYTES {
            return Err(invalid());
        }
        Ok(total)
    }

    fn write_index(&self, output: &mut impl Write) -> io::Result<()> {
        output.write_all(&MAGIC)?;
        output.write_all(&self.approved_root.directory)?;
        output.write_all(&self.approved_root.revision)?;
        output.write_all(&(self.directories.len() as u16).to_le_bytes())?;
        output.write_all(&(self.companions.len() as u16).to_le_bytes())?;
        output.write_all(
            &self
                .primary
                .as_ref()
                .and_then(|change| change.content_length)
                .unwrap_or(NO_CONTENT)
                .to_le_bytes(),
        )?;
        write_time(
            output,
            self.primary
                .as_ref()
                .and_then(|change| change.last_write_time),
        )?;
        for directory in &self.directories {
            write_path(output, &directory.path)?;
            output.write_all(&directory.parent)?;
            output.write_all(&directory.directory)?;
        }
        for change in &self.companions {
            write_companion(output, change)?;
        }
        Ok(())
    }
}

impl CompanionChange {
    fn valid_identities(&self) -> bool {
        let previous = match self {
            Self::Write {
                directory,
                previous,
                ..
            } => {
                if *directory == [0; 16] {
                    return false;
                }
                previous.as_ref()
            }
            Self::SetLastWriteTime { previous, .. } | Self::Remove(previous) => Some(previous),
        };
        previous.is_none_or(|previous| {
            previous.directory != [0; 16]
                && previous.resource.0 != [0; 16]
                && previous.version.0 != [0; 16]
        })
    }
}

pub struct CheckpointReader<R> {
    index: Cursor<Zeroizing<Vec<u8>>>,
    streams: VecDeque<(R, u64)>,
}

impl<R: Read> Read for CheckpointReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let read = self.index.read(output)?;
        if read != 0 {
            return Ok(read);
        }
        while let Some((reader, remaining)) = self.streams.front_mut() {
            if *remaining == 0 {
                if reader.read(&mut [0])? != 0 {
                    return Err(invalid());
                }
                self.streams.pop_front();
                continue;
            }
            let count = usize::try_from(*remaining).map_or(output.len(), |n| output.len().min(n));
            let read = reader.read(&mut output[..count])?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            *remaining -= read as u64;
            return Ok(read);
        }
        Ok(0)
    }
}

struct CountBytes(usize);

impl Write for CountBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_add(bytes.len()).ok_or_else(invalid)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_companion(output: &mut impl Write, change: &CompanionChange) -> io::Result<()> {
    match change {
        CompanionChange::Write {
            path,
            directory,
            previous,
            length,
            last_write_time,
        } => {
            output.write_all(&[u8::from(previous.is_some())])?;
            write_path(output, path)?;
            output.write_all(directory)?;
            output.write_all(&length.to_le_bytes())?;
            write_time(output, *last_write_time)?;
            if let Some(previous) = previous {
                write_revision(output, previous)?;
            }
        }
        CompanionChange::SetLastWriteTime { previous, time } => {
            output.write_all(&[2])?;
            write_revision(output, previous)?;
            write_time(output, Some(*time))?;
        }
        CompanionChange::Remove(previous) => {
            output.write_all(&[3])?;
            write_revision(output, previous)?;
        }
    }
    Ok(())
}

fn read_companion(input: &mut impl Read, wide: bool) -> io::Result<CompanionChange> {
    Ok(match read_array::<1>(input)?[0] {
        flag @ (0 | 1) => CompanionChange::Write {
            path: read_path(input)?,
            directory: read_array(input)?,
            length: read_length(input, wide)?.ok_or_else(invalid)?,
            last_write_time: read_time(input)?,
            previous: if flag == 1 {
                Some(read_revision(input)?)
            } else {
                None
            },
        },
        2 => CompanionChange::SetLastWriteTime {
            previous: read_revision(input)?,
            time: read_time(input)?.ok_or_else(invalid)?,
        },
        3 => CompanionChange::Remove(read_revision(input)?),
        _ => return Err(invalid()),
    })
}

fn write_revision(output: &mut impl Write, revision: &CompanionRevision) -> io::Result<()> {
    write_path(output, &revision.path)?;
    output.write_all(&revision.directory)?;
    output.write_all(&revision.resource.0)?;
    output.write_all(&revision.version.0)
}

fn read_revision(input: &mut impl Read) -> io::Result<CompanionRevision> {
    Ok(CompanionRevision {
        path: read_path(input)?,
        directory: read_array(input)?,
        resource: ResourceId(read_array(input)?),
        version: VersionId(read_array(input)?),
    })
}

fn write_path(output: &mut impl Write, path: &DraftPath) -> io::Result<()> {
    let bytes = path.as_str().as_bytes();
    output.write_all(&(bytes.len() as u16).to_le_bytes())?;
    output.write_all(bytes)
}

fn read_path(input: &mut impl Read) -> io::Result<DraftPath> {
    let length = usize::from(u16::from_le_bytes(read_array(input)?));
    if !(1..=MAX_PATH_BYTES).contains(&length) {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    input.read_exact(&mut bytes)?;
    DraftPath::new(std::str::from_utf8(&bytes).map_err(|_| invalid())?)
}

fn read_count(input: &mut impl Read) -> io::Result<usize> {
    let count = usize::from(u16::from_le_bytes(read_array(input)?));
    (count <= MAX_ENTRIES).then_some(count).ok_or_else(invalid)
}

fn read_length(input: &mut impl Read, wide: bool) -> io::Result<Option<u64>> {
    if !wide {
        let length = u32::from_le_bytes(read_array(input)?);
        return Ok((length != u32::MAX).then_some(u64::from(length)));
    }
    let length = u64::from_le_bytes(read_array(input)?);
    Ok((length != NO_CONTENT).then_some(length))
}

fn write_time(output: &mut impl Write, time: Option<LastWriteTime>) -> io::Result<()> {
    output.write_all(&time.map_or(0, LastWriteTime::ticks).to_le_bytes())
}

fn read_time(input: &mut impl Read) -> io::Result<Option<LastWriteTime>> {
    let ticks = u64::from_le_bytes(read_array(input)?);
    if ticks == 0 {
        return Ok(None);
    }
    LastWriteTime::from_ticks(ticks)
        .map(Some)
        .ok_or_else(invalid)
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid workspace checkpoint payload",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> WorkspaceCheckpoint {
        let previous = |name| CompanionRevision {
            path: DraftPath::new(name).unwrap(),
            directory: [1; 16],
            resource: ResourceId([4; 16]),
            version: VersionId([5; 16]),
        };
        WorkspaceCheckpoint {
            approved_root: ManifestId {
                directory: [1; 16],
                revision: [2; 16],
            },
            primary: Some(PrimaryChange {
                content_length: Some(4),
                last_write_time: None,
            }),
            directories: vec![NewDirectory {
                path: DraftPath::new("Data").unwrap(),
                parent: [1; 16],
                directory: [3; 16],
            }],
            companions: vec![
                CompanionChange::Write {
                    path: DraftPath::new(r"Data\Note").unwrap(),
                    directory: [3; 16],
                    previous: Some(previous("Old")),
                    length: 4,
                    last_write_time: LastWriteTime::from_ticks(123),
                },
                CompanionChange::SetLastWriteTime {
                    previous: previous("Metadata"),
                    time: LastWriteTime::from_ticks(456).unwrap(),
                },
                CompanionChange::Remove(previous("Discard")),
            ],
        }
    }

    #[test]
    fn workspace_checkpoint_round_trips_metadata_and_stream_order() {
        let draft = draft();
        let (length, mut reader) = draft.encode([&b"main"[..], &b"note"[..]]).unwrap();
        let mut bytes = Vec::new();
        let mut block = [0; 5];
        loop {
            let read = reader.read(&mut block).unwrap();
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&block[..read]);
        }
        assert_eq!(bytes.len() as u64, length);
        let mut input = bytes.as_slice();
        assert!(WorkspaceCheckpoint::read_index(&mut input, length).unwrap() == draft);
        assert_eq!(input, b"mainnote");
        assert!(WorkspaceCheckpoint::read_index(&mut bytes.as_slice(), length + 1).is_err());
        assert!(WorkspaceCheckpoint::read_index(&mut bytes.as_slice(), length - 1).is_err());
        assert!(DraftPath::new(r"Data\..\outside").is_err());
        assert!(DraftPath::new(r"\outside").is_err());
    }

    /// Encode a checkpoint in the version-1 layout (u32 lengths).
    fn version_one(draft: &WorkspaceCheckpoint, content: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC_V1.to_vec();
        bytes.extend_from_slice(&draft.approved_root.directory);
        bytes.extend_from_slice(&draft.approved_root.revision);
        bytes.extend_from_slice(&(draft.directories.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(draft.companions.len() as u16).to_le_bytes());
        let primary = draft.primary.as_ref().unwrap();
        bytes.extend_from_slice(&(primary.content_length.unwrap() as u32).to_le_bytes());
        write_time(&mut bytes, primary.last_write_time).unwrap();
        for directory in &draft.directories {
            write_path(&mut bytes, &directory.path).unwrap();
            bytes.extend_from_slice(&directory.parent);
            bytes.extend_from_slice(&directory.directory);
        }
        for change in &draft.companions {
            let mut record = Vec::new();
            write_companion(&mut record, change).unwrap();
            if let CompanionChange::Write { path, .. } = change {
                // Tag, path, directory and the low half of the length stay.
                let high = 1 + 2 + path.as_str().len() + 16 + 4;
                record.drain(high..high + 4);
            }
            bytes.extend_from_slice(&record);
        }
        bytes.extend_from_slice(content);
        bytes
    }

    #[test]
    fn version_one_checkpoint_recovers_under_the_wide_reader() {
        let draft = draft();
        let old = version_one(&draft, b"mainnote");
        let mut input = old.as_slice();
        assert!(WorkspaceCheckpoint::read_index(&mut input, old.len() as u64).unwrap() == draft);
        assert_eq!(input, b"mainnote");
        let (_, mut reader) = draft.encode([&b"main"[..], &b"note"[..]]).unwrap();
        let mut new = Vec::new();
        reader.read_to_end(&mut new).unwrap();
        assert_eq!(&new[..8], b"MXWCP\0\x02\0");
        assert_eq!(new.len(), old.len() + 8);
    }

    #[test]
    fn checkpoint_index_carries_lengths_above_four_gib() {
        let mut draft = draft();
        let large = u64::from(u32::MAX) + 1;
        draft.primary.as_mut().unwrap().content_length = Some(large);
        let mut index = Vec::new();
        draft.write_index(&mut index).unwrap();
        // The companion write in `draft()` carries four bytes.
        let object_length = index.len() as u64 + large + 4;
        assert!(
            WorkspaceCheckpoint::read_index(&mut index.as_slice(), object_length).unwrap() == draft
        );
    }

    #[test]
    fn checkpoint_reader_rejects_truncated_or_overlong_streams() {
        let draft = draft();
        assert!(draft.encode([&b"main"[..]]).is_err());
        let (_, mut short) = draft.encode([&b"bad"[..], &b"note"[..]]).unwrap();
        assert_eq!(
            io::copy(&mut short, &mut io::sink()).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let (_, mut long) = draft.encode([&b"main"[..], &b"extra"[..]]).unwrap();
        assert_eq!(
            io::copy(&mut long, &mut io::sink()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
