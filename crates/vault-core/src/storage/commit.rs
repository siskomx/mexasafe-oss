//! Linux reference backend for one protected directory and collection.
//! All files must live on the same filesystem under service-only ownership.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use vault_protocol::ResourceId;

use super::{
    envelope::{self, CollectionKey},
    manifest::{self, Entry, ManifestId, Target},
    object::{self, ObjectIdentity, VersionId},
};

pub use super::commit_record::Head;
use super::commit_record::{RECORD_BYTES, RecordError, id_bytes, open_record, seal_record};

impl From<RecordError> for Error {
    fn from(value: RecordError) -> Self {
        match value {
            RecordError::InvalidRecord => Self::InvalidRecord,
            RecordError::Entropy(error) => Self::Entropy(error),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Publication created a visible link but directory flush failed.
    /// Reconcile storage before acknowledging or retrying the operation.
    DurabilityUnknown(io::Error),
    Conflict,
    InvalidRecord,
    MissingDependency,
    Entropy(getrandom::Error),
    Object(object::Error),
    Manifest(manifest::Error),
    Envelope(envelope::Error),
}

/// The caller provisions and protects this directory, including its ancestors.
/// Each store directory belongs to exactly one vault and collection generation.
pub struct Store {
    directory: PathBuf,
    sync: File,
}

pub struct PreparedCommit<'a> {
    store: &'a Store,
    staged: Staging,
    next: Head,
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        let directory = directory.canonicalize().map_err(Error::Io)?;
        let sync = File::open(&directory).map_err(Error::Io)?;
        if !sync.metadata().map_err(Error::Io)?.is_dir() {
            return Err(Error::Io(io::ErrorKind::NotADirectory.into()));
        }
        Ok(Self { directory, sync })
    }

    pub fn stage_object(
        &self,
        key: &CollectionKey,
        object: ResourceId,
        version: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<Target, Error> {
        let id = ObjectIdentity {
            vault: key.identity().vault,
            object,
            version,
        };
        let (stage, mut file) = self.staging()?;
        let version_key = object::seal(id, length, plaintext, &mut file).map_err(Error::Object)?;
        let key_envelope = key
            .wrap_version(id, &version_key)
            .map_err(Error::Envelope)?;
        file.sync_all().map_err(Error::Io)?;
        self.link(&stage, &self.object_path(object, version))?;
        Ok(Target::File {
            object,
            version,
            length,
            key_envelope,
            created_at: manifest::version_creation_time(),
            last_write_time: None,
        })
    }

    /// A snapshot can reference only blobs already linked in this store.
    /// Only the service constructs entries and supplies trusted references.
    pub fn stage_directory(
        &self,
        key: &CollectionKey,
        id: ManifestId,
        entries: &[Entry],
    ) -> Result<(), Error> {
        for entry in entries {
            let path = match entry.target {
                Target::Directory(child) => self.directory_path(child),
                Target::File {
                    object, version, ..
                } => self.object_path(object, version),
            };
            if !exists(&path)? {
                return Err(Error::MissingDependency);
            }
        }
        let blob = manifest::seal(key, id, entries).map_err(Error::Manifest)?;
        let stage = self.flush_record(&blob)?;
        self.link(&stage, &self.directory_path(id))
    }

    pub fn read_directory(&self, key: &CollectionKey, id: ManifestId) -> Result<Vec<Entry>, Error> {
        let file = File::open(self.directory_path(id)).map_err(Error::Io)?;
        let mut blob = Vec::new();
        file.take(manifest::MAX_MANIFEST_BYTES as u64 + 1)
            .read_to_end(&mut blob)
            .map_err(Error::Io)?;
        manifest::open(key, id, &blob).map_err(Error::Manifest)
    }

    pub fn read_object(
        &self,
        key: &CollectionKey,
        target: &Target,
        output: impl Write,
    ) -> Result<(), Error> {
        let Target::File {
            object,
            version,
            length,
            key_envelope,
            ..
        } = target
        else {
            return Err(Error::InvalidRecord);
        };
        let identity = ObjectIdentity {
            vault: key.identity().vault,
            object: *object,
            version: *version,
        };
        let version_key = key
            .unwrap_version(identity, key_envelope)
            .map_err(Error::Envelope)?;
        let file = File::open(self.object_path(*object, *version)).map_err(Error::Io)?;
        object::open(identity, *length, &version_key, file, output).map_err(Error::Object)
    }

    /// Find the highest contiguous commit under the append-only storage
    /// invariant. Reject corruption in the selected commit and its predecessor.
    /// Concurrent publishers may add a successor after this snapshot is read.
    pub fn head(&self, key: &CollectionKey) -> Result<Option<Head>, Error> {
        let Some(sequence) = self.latest_sequence()? else {
            return Ok(None);
        };
        self.head_at(key, sequence).map(Some)
    }

    /// Read a retained root. An external trusted checkpoint is still required
    /// to detect deletion of a whole valid suffix of the commit sequence.
    pub fn head_at(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        let (root, previous) = self.read_record(key, sequence)?;
        if sequence == 1 {
            if previous != [0; 32] {
                return Err(Error::InvalidRecord);
            }
        } else if sequence == 0 || previous != id_bytes(self.read_record(key, sequence - 1)?.0) {
            return Err(Error::InvalidRecord);
        }
        self.read_directory(key, root)?;
        Ok(Head { sequence, root })
    }

    /// Validate dependencies and flush a commit record before entering the
    /// service authority lock. A competing writer may still win publication.
    pub fn prepare(
        &self,
        key: &CollectionKey,
        expected: Option<Head>,
        root: ManifestId,
    ) -> Result<PreparedCommit<'_>, Error> {
        if self.head(key)? != expected {
            return Err(Error::Conflict);
        }
        if expected.is_some_and(|head| head.root == root) {
            return Err(Error::InvalidRecord);
        }
        self.read_directory(key, root)?;
        let sequence = expected
            .map_or(0, |head| head.sequence)
            .checked_add(1)
            .ok_or(Error::InvalidRecord)?;
        let next = Head { sequence, root };
        let record = seal_record(key, next, expected.map(|head| head.root))?;
        let staged = self.flush_record(&record)?;
        Ok(PreparedCommit {
            store: self,
            staged,
            next,
        })
    }

    fn latest_sequence(&self) -> Result<Option<u64>, Error> {
        if !exists(&self.commit_path(1))? {
            return Ok(None);
        }
        let mut low: u64 = 1;
        let mut high: u64 = 2;
        while exists(&self.commit_path(high))? {
            if high == u64::MAX {
                return Ok(Some(high));
            }
            low = high;
            high = high.saturating_mul(2);
        }
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if exists(&self.commit_path(mid))? {
                low = mid;
            } else {
                high = mid;
            }
        }
        Ok(Some(low))
    }

    fn read_record(
        &self,
        key: &CollectionKey,
        sequence: u64,
    ) -> Result<(ManifestId, [u8; 32]), Error> {
        let file = File::open(self.commit_path(sequence)).map_err(Error::Io)?;
        let mut record = Vec::new();
        file.take(RECORD_BYTES as u64 + 1)
            .read_to_end(&mut record)
            .map_err(Error::Io)?;
        open_record(key, sequence, &record).map_err(Error::from)
    }

    fn staging(&self) -> Result<(Staging, File), Error> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(Error::Entropy)?;
        let path = self.directory.join(format!(".stage-{}", hex(&id)));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(Error::Io)?;
        Ok((Staging(path), file))
    }

    fn flush_record(&self, record: &[u8]) -> Result<Staging, Error> {
        let (stage, mut file) = self.staging()?;
        file.write_all(record).map_err(Error::Io)?;
        file.sync_all().map_err(Error::Io)?;
        Ok(stage)
    }

    fn link(&self, stage: &Staging, path: &Path) -> Result<(), Error> {
        fs::hard_link(&stage.0, path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Error::Conflict
            } else {
                Error::Io(error)
            }
        })?;
        self.sync.sync_all().map_err(Error::DurabilityUnknown)
    }

    fn commit_path(&self, sequence: u64) -> PathBuf {
        self.directory.join(format!("c-{sequence:016x}"))
    }

    fn directory_path(&self, id: ManifestId) -> PathBuf {
        self.directory.join(format!("d-{}", hex(&id_bytes(id))))
    }

    fn object_path(&self, object: ResourceId, version: VersionId) -> PathBuf {
        self.directory
            .join(format!("o-{}-{}", hex(&object.0), hex(&version.0)))
    }
}

impl PreparedCommit<'_> {
    /// Final publication is one exclusive link followed by a directory flush.
    /// Drop the prepared commit to cancel before this step.
    pub fn publish(self) -> Result<Head, Error> {
        self.store
            .link(&self.staged, &self.store.commit_path(self.next.sequence))?;
        Ok(self.next)
    }
}

struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn exists(path: &Path) -> Result<bool, Error> {
    path.try_exists().map_err(Error::Io)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(DIGITS[usize::from(byte >> 4)] as char);
        output.push(DIGITS[usize::from(byte & 15)] as char);
    }
    output
}
