//! Bounded record operations backed by a private SQLite connection.

pub mod approval;
mod endpoint;
mod image;
pub mod provision;
#[cfg(test)]
mod tests;

use std::io;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, ManifestId, Name, Target},
    object::VersionId,
    sqlite::{self, Head, Store},
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger,
    coordinator::{self, Coordinator, DatabaseAccess as Access, DocumentTarget, PublishError},
    sessions::ExecutionIdentity,
};

use image::{Database, MAX_IMAGE_BYTES};

pub use super::DispatchError;
pub use vault_protocol::database::{MAX_VALUE_BYTES, RecordId};

const IMAGE_NAME: &str = "database.rows";

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Audit(ledger::Error),
    Store(sqlite::Error),
    Engine(rusqlite::Error),
    Entropy(getrandom::Error),
    InvalidImage,
    InvalidInput,
    Conflict,
    Capacity,
}

impl From<sqlite::Error> for Error {
    fn from(value: sqlite::Error) -> Self {
        Self::Store(value)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Engine(value)
    }
}

/// A reviewed read returns at most a single bounded record to the service's
/// verified delivery callback.
pub struct Record<'a> {
    pub revision: u64,
    pub value: &'a [u8],
}

pub struct Put<'a> {
    pub id: RecordId,
    /// Zero requests creation. Updates require the exact observed revision.
    pub expected_revision: u64,
    pub value: &'a [u8],
}

/// The service selects a dedicated collection, resource, and session from
/// trusted policy. The connector never receives this handle or its key.
pub struct Gateway<'a> {
    authority: &'a Coordinator,
    target: DocumentTarget,
    caller: ExecutionIdentity,
    store: &'a mut Store,
    key: &'a CollectionKey,
    audit: Option<&'a ledger::Ledger>,
}

impl<'a> Gateway<'a> {
    pub fn bind(
        authority: &'a Coordinator,
        target: DocumentTarget,
        caller: ExecutionIdentity,
        store: &'a mut Store,
        key: &'a CollectionKey,
    ) -> Result<Self, Error> {
        if target.resource.0 == [0; 16]
            || store.scope() != key.identity()
            || target.vault != key.identity().vault
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            authority,
            target,
            caller,
            store,
            key,
            audit: None,
        })
    }

    pub(super) fn with_audit(mut self, ledger: Option<&'a ledger::Ledger>) -> Self {
        self.audit = ledger;
        self
    }

    /// The delivery must be bounded and nonblocking and must not re-enter
    /// the authority, which stays locked through the verified reply.
    pub fn read<T>(
        &self,
        id: RecordId,
        deliver: impl FnOnce(Option<Record<'_>>) -> T,
    ) -> Result<T, Error> {
        let access = Access::Read;
        self.admit(access)?;
        if id.0 == [0; 16] {
            return Err(Error::InvalidInput);
        }
        let (_, database) = self.load(access)?;
        let row = database.read(id)?;
        self.authority
            .deliver_database(self.caller, self.target, || {
                deliver(row.as_ref().map(|row| Record {
                    revision: row.revision,
                    value: &row.value,
                }))
            })
            .map_err(Error::Authority)
    }

    pub fn put(&mut self, change: Put<'_>) -> Result<u64, Error> {
        let admission = self.admit(Access::Write)?;
        let mut outcome = ledger::DatabaseWriteOutcome::Rejected;
        let result = self.put_admitted(change, &mut outcome);
        super::approval::finish_write(self.audit, self.target, admission, outcome);
        result
    }

    fn put_admitted(
        &mut self,
        change: Put<'_>,
        outcome: &mut ledger::DatabaseWriteOutcome,
    ) -> Result<u64, Error> {
        let access = Access::Write;
        let (head, mut database) = self.load(access)?;
        let check = || {
            self.authority
                .require_database(self.caller, self.target, access)
                .map_err(Error::Authority)
        };
        check()?;
        let revision = database.put(change)?;
        let bytes = database.snapshot(check)?;
        check()?;
        let root = stage(
            self.store,
            self.key,
            self.target.resource,
            Some(head),
            &bytes,
        )?;
        let prepared = self.store.prepare(self.key, Some(head), root)?;
        let published = self
            .authority
            .publish_database(self.caller, self.target, || self.store.publish(prepared));
        *outcome = match &published {
            Ok(_) => ledger::DatabaseWriteOutcome::Committed,
            Err(PublishError::Storage(sqlite::Error::DurabilityUnknown(_))) => {
                ledger::DatabaseWriteOutcome::Unconfirmed
            }
            Err(_) => ledger::DatabaseWriteOutcome::Rejected,
        };
        published.map_err(|error| match error {
            PublishError::Authority(error) => Error::Authority(error),
            PublishError::Storage(error) => Error::Store(error),
        })?;
        Ok(revision)
    }

    fn admit(&self, access: Access) -> Result<Option<ledger::DatabaseAdmission>, Error> {
        super::approval::admit(self.authority, self.caller, self.target, access, self.audit)
            .map_err(|error| match error {
                ledger::Error::Authority(error) => Error::Authority(error),
                ledger::Error::AuditCapacity => Error::Capacity,
                error => Error::Audit(error),
            })
    }

    fn load(&self, access: Access) -> Result<(Head, Database), Error> {
        let check = || {
            self.authority
                .require_database(self.caller, self.target, access)
                .map_err(Error::Authority)
        };
        read_database(self.store, self.key, self.target.resource, check)
    }
}

fn read_database(
    store: &Store,
    key: &CollectionKey,
    resource: ResourceId,
    check: impl Fn() -> Result<(), Error> + Copy,
) -> Result<(Head, Database), Error> {
    check()?;
    let head = store.head(key)?.ok_or(Error::InvalidImage)?;
    let entries = store.read_directory(key, head.root)?;
    let [entry] = entries.as_slice() else {
        return Err(Error::InvalidImage);
    };
    let Target::File { object, length, .. } = entry.target else {
        return Err(Error::InvalidImage);
    };
    if object != resource || entry.name.as_str() != IMAGE_NAME || length > MAX_IMAGE_BYTES as u64 {
        return Err(Error::InvalidImage);
    }
    let mut output = SnapshotOutput {
        bytes: zeroize::Zeroizing::new(Vec::with_capacity(length as usize)),
        check,
        error: None,
    };
    let read = store.read_object(key, &entry.target, &mut output);
    if let Some(error) = output.error {
        return Err(error);
    }
    read?;
    if output.bytes.len() != length as usize {
        return Err(Error::InvalidImage);
    }
    Ok((head, Database::from_snapshot(&output.bytes, check)?))
}

struct SnapshotOutput<F> {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    check: F,
    error: Option<Error>,
}

impl<F: Fn() -> Result<(), Error>> io::Write for SnapshotOutput<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(error) = (self.check)() {
            self.error = Some(error);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if bytes.len() > self.bytes.capacity() - self.bytes.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
fn provision_empty(
    store: &mut Store,
    key: &CollectionKey,
    resource: ResourceId,
) -> Result<Head, Error> {
    if resource.0 == [0; 16] || store.head(key)?.is_some() {
        return Err(Error::InvalidInput);
    }
    let bytes = Database::empty()?.snapshot(|| Ok(()))?;
    let root = stage(store, key, resource, None, &bytes)?;
    let prepared = store.prepare(key, None, root)?;
    store.publish(prepared).map_err(Error::Store)
}

fn stage(
    store: &mut Store,
    key: &CollectionKey,
    resource: ResourceId,
    head: Option<Head>,
    bytes: &[u8],
) -> Result<ManifestId, Error> {
    let target = store.stage_object(
        key,
        resource,
        VersionId(fresh_id()?),
        bytes.len() as u64,
        bytes,
    )?;
    let root = ManifestId {
        directory: match head {
            Some(head) => head.root.directory,
            None => fresh_id()?,
        },
        revision: fresh_id()?,
    };
    let name = Name::new(IMAGE_NAME).map_err(|_| Error::InvalidImage)?;
    store.stage_directory(key, root, &[Entry { name, target }])?;
    Ok(root)
}

fn fresh_id() -> Result<[u8; 16], Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::Entropy)?;
    Ok(id)
}
