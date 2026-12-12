//! Bound snapshots of authenticated PostgreSQL ciphertext.

use std::{
    fs::OpenOptions,
    future::Future,
    io::{self, Read, Write},
    path::Path,
};

use sha2::{Digest, Sha256};
use tokio::{task::JoinHandle, time::timeout};
use tokio_postgres::{Client, IsolationLevel, Transaction};
use vault_core::storage::{
    database_record::{self, MAX_SEALED_BYTES},
    envelope::{CollectionIdentity, CollectionKey},
};
use vault_protocol::{ResourceId, database::RecordId};

use super::{Endpoint, IO_DEADLINE, connection_config, destination_binding};

const LEGACY_FORMAT: [u8; 8] = *b"MXPGB\0\x01\0";
const HISTORY_FORMAT: [u8; 8] = *b"MXPGB\0\x02\0";
const PAGE_ROWS: i64 = 256;
const HEADER_BYTES: usize = 8 + 48 + 16 + 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    CurrentOnly,
    History,
}

#[derive(Clone, Copy)]
enum Section {
    Current,
    History,
}

impl Version {
    fn sections(self) -> &'static [Section] {
        match self {
            Self::CurrentOnly => &[Section::Current],
            Self::History => &[Section::Current, Section::History],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub collection: CollectionIdentity,
    pub resource: ResourceId,
    pub destination: [u8; 32],
}

impl Binding {
    pub fn for_endpoint(
        collection: CollectionIdentity,
        resource: ResourceId,
        endpoint: Endpoint<'_>,
    ) -> Self {
        Self {
            collection,
            resource,
            destination: endpoint_binding(endpoint),
        }
    }

    fn header(self, key: &CollectionKey, version: Version) -> Result<[u8; HEADER_BYTES], Error> {
        if self.collection != key.identity()
            || self.collection.vault.0 == [0; 16]
            || self.collection.collection == [0; 16]
            || self.collection.key_id == [0; 16]
            || self.resource.0 == [0; 16]
            || self.destination == [0; 32]
        {
            return Err(Error::WrongBinding);
        }
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(&match version {
            Version::CurrentOnly => LEGACY_FORMAT,
            Version::History => HISTORY_FORMAT,
        });
        header[8..24].copy_from_slice(&self.collection.vault.0);
        header[24..40].copy_from_slice(&self.collection.collection);
        header[40..56].copy_from_slice(&self.collection.key_id);
        header[56..72].copy_from_slice(&self.resource.0);
        header[72..].copy_from_slice(&self.destination);
        Ok(header)
    }
}

/// Keep this digest in independent checkpoint custody. Each row also
/// authenticates to the collection key, resource, record, and revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint(pub [u8; 32]);

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Connection(super::Error),
    Engine(tokio_postgres::Error),
    Ciphertext(database_record::Error),
    WrongBinding,
    InvalidArchive,
    WrongCheckpoint,
    DestinationUnavailable,
    Timeout,
    Unconfirmed,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Capture a consistent read-only snapshot through an administrator-selected
/// backup login. The output path must be new and under a protected parent.
pub async fn capture(
    endpoint: Endpoint<'_>,
    binding: Binding,
    key: &CollectionKey,
    path: &Path,
) -> Result<Checkpoint, Error> {
    let header = binding.header(key, Version::History)?;
    if endpoint_binding(endpoint) != binding.destination {
        return Err(Error::WrongBinding);
    }
    let mut service = Maintenance::connect(endpoint).await?;
    let tx = sql(service
        .client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start())
    .await?;
    require_binding(&tx, binding.resource).await?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut archive = Archive::new(io::BufWriter::new(&mut file));
    archive.write(&header)?;
    for &section in Version::History.sections() {
        snapshot_rows(&tx, binding, key, &mut archive, section).await?;
    }
    archive.stream.flush()?;
    let checkpoint = archive.checkpoint();
    sql(tx.commit()).await?;
    file.sync_all()?;
    Ok(checkpoint)
}

async fn require_binding(tx: &Transaction<'_>, resource: ResourceId) -> Result<(), Error> {
    let row = sql(tx.query_opt(
        "SELECT resource, record_limit, history_limit FROM mexasafe.binding",
        &[],
    ))
    .await?
    .ok_or(Error::WrongBinding)?;
    let found: &[u8] = row.try_get(0).map_err(Error::Engine)?;
    if found != resource.0
        || row.try_get::<_, i64>(1).map_err(Error::Engine)? <= 0
        || row.try_get::<_, i64>(2).map_err(Error::Engine)? <= 0
    {
        return Err(Error::WrongBinding);
    }
    Ok(())
}

async fn snapshot_rows(
    tx: &Transaction<'_>,
    binding: Binding,
    key: &CollectionKey,
    archive: &mut Archive<impl Write>,
    section: Section,
) -> Result<(), Error> {
    let query = match section {
        Section::Current => "SELECT id, revision, substring(body for $3::int)
            FROM mexasafe.records WHERE (id, revision) > ($1, $2) ORDER BY id, revision LIMIT $4",
        Section::History => "SELECT id, revision, substring(body for $3::int)
            FROM mexasafe.record_history WHERE (id, revision) > ($1, $2) ORDER BY id, revision LIMIT $4",
    };
    let mut cursor = Cursor::default();
    loop {
        let rows = sql(tx.query(
            query,
            &[
                &cursor.id,
                &cursor.revision,
                &((MAX_SEALED_BYTES + 1) as i32),
                &PAGE_ROWS,
            ],
        ))
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let id: &[u8] = row.try_get(0).map_err(Error::Engine)?;
            let revision = row.try_get::<_, i64>(1).map_err(Error::Engine)?;
            let body: &[u8] = row.try_get(2).map_err(Error::Engine)?;
            let id = id.try_into().map_err(|_| Error::InvalidArchive)?;
            let row = checked_row(binding, key, id, revision, body, &mut cursor, section)?;
            archive.write(&(row.body.len() as u16).to_le_bytes())?;
            archive.write(&row.id)?;
            archive.write(&row.revision.to_le_bytes())?;
            archive.write(row.body)?;
        }
    }
    archive.write(&0u16.to_le_bytes())?;
    Ok(())
}

/// Inspect an archive using an independently selected checkpoint and the
/// recovery-derived collection key. This performs no engine operation.
pub fn verify(
    source: impl Read,
    binding: Binding,
    key: &CollectionKey,
    expected: Checkpoint,
) -> Result<(), Error> {
    let mut archive = Archive::new(io::BufReader::new(source));
    let version = archive.check_header(binding, key)?;
    archive.verify_rows(binding, key, expected, version)
}

/// Restore exact ciphertext to an empty, quarantined database. The caller
/// selects the destination with separate restore authority. Its logical
/// resource ID must match, including when its TLS endpoint has changed.
/// Every row and the complete checkpoint are verified before remote commit.
pub async fn restore(
    endpoint: Endpoint<'_>,
    source: impl Read,
    binding: Binding,
    key: &CollectionKey,
    expected: Checkpoint,
) -> Result<(), Error> {
    restore_inner(endpoint, source, binding, key, expected, false).await
}

/// Restore into an empty destination or verify the exact contents of a
/// previously restored destination while holding the same engine locks.
pub(crate) async fn restore_or_verify(
    endpoint: Endpoint<'_>,
    source: impl Read,
    binding: Binding,
    key: &CollectionKey,
    expected: Checkpoint,
) -> Result<(), Error> {
    restore_inner(endpoint, source, binding, key, expected, true).await
}

async fn restore_inner(
    endpoint: Endpoint<'_>,
    source: impl Read,
    binding: Binding,
    key: &CollectionKey,
    expected: Checkpoint,
    allow_existing: bool,
) -> Result<(), Error> {
    let mut archive = Archive::new(io::BufReader::new(source));
    let version = archive.check_header(binding, key)?;
    let mut service = Maintenance::connect(endpoint).await?;
    let tx = sql(service.client.transaction()).await?;
    let accepted = sql(tx.query_one(
        "SELECT mexasafe.begin_restore($1)",
        &[&binding.resource.0.as_slice()],
    ))
    .await?;
    if !accepted.try_get::<_, bool>(0).map_err(Error::Engine)? {
        if !allow_existing {
            return Err(Error::DestinationUnavailable);
        }
        require_binding(&tx, binding.resource).await?;
        archive.verify_rows(binding, key, expected, version)?;
        if version == Version::CurrentOnly {
            let present =
                sql(tx.query_one("SELECT EXISTS (SELECT 1 FROM mexasafe.record_history)", &[]))
                    .await?;
            if present.try_get::<_, bool>(0).map_err(Error::Engine)? {
                return Err(Error::WrongCheckpoint);
            }
        }
        let mut actual = Archive::new(io::sink());
        actual.write(&binding.header(key, version)?)?;
        for &section in version.sections() {
            snapshot_rows(&tx, binding, key, &mut actual, section).await?;
        }
        if actual.checkpoint() != expected {
            return Err(Error::WrongCheckpoint);
        }
        return sql(tx.rollback()).await;
    }
    require_binding(&tx, binding.resource).await?;
    for &section in version.sections() {
        let statement = match section {
            Section::Current => {
                "INSERT INTO mexasafe.records (id, revision, body) VALUES ($1,$2,$3)"
            }
            Section::History => {
                "INSERT INTO mexasafe.record_history (id, revision, body) VALUES ($1,$2,$3)"
            }
        };
        let insert = sql(tx.prepare(statement)).await?;
        let mut cursor = Cursor::default();
        let mut buffer = [0; MAX_SEALED_BYTES];
        while let Some(row) = archive.read_row(binding, key, &mut cursor, &mut buffer, section)? {
            sql(tx.execute(&insert, &[&row.id.as_slice(), &row.revision, &row.body])).await?;
        }
    }
    archive.check_end(expected)?;
    sql(tx.commit()).await.map_err(|_| Error::Unconfirmed)
}

fn endpoint_binding(endpoint: Endpoint<'_>) -> [u8; 32] {
    destination_binding(
        &endpoint.host.to_ascii_lowercase(),
        endpoint.port,
        endpoint.database,
        endpoint.trusted_ca_der,
    )
}

struct Maintenance {
    client: Client,
    driver: JoinHandle<()>,
}

impl Maintenance {
    async fn connect(endpoint: Endpoint<'_>) -> Result<Self, Error> {
        let (config, tls) = connection_config(endpoint).map_err(Error::Connection)?;
        let (client, connection) = sql(config.connect(tls)).await?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { client, driver })
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn sql<T>(call: impl Future<Output = Result<T, tokio_postgres::Error>>) -> Result<T, Error> {
    timeout(IO_DEADLINE, call)
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Engine)
}

struct Row<'a> {
    id: [u8; 16],
    revision: i64,
    body: &'a [u8],
}

#[derive(Default)]
struct Cursor {
    id: Vec<u8>,
    revision: i64,
}

fn checked_row<'a>(
    binding: Binding,
    key: &CollectionKey,
    id: [u8; 16],
    revision: i64,
    body: &'a [u8],
    cursor: &mut Cursor,
    section: Section,
) -> Result<Row<'a>, Error> {
    let ordered = match section {
        Section::Current => id.as_slice() > cursor.id.as_slice(),
        Section::History => (id.as_slice(), revision) > (cursor.id.as_slice(), cursor.revision),
    };
    if !ordered || revision <= 0 {
        return Err(Error::InvalidArchive);
    }
    let context = database_record::Context {
        resource: binding.resource,
        record: RecordId(id),
        revision: revision as u64,
    };
    database_record::open(key, context, body).map_err(Error::Ciphertext)?;
    cursor.id.clear();
    cursor.id.extend(id);
    cursor.revision = revision;
    Ok(Row { id, revision, body })
}

struct Archive<T> {
    stream: T,
    digest: Sha256,
}

impl<T> Archive<T> {
    fn new(stream: T) -> Self {
        Self {
            stream,
            digest: Sha256::new(),
        }
    }

    fn checkpoint(self) -> Checkpoint {
        Checkpoint(self.digest.finalize().into())
    }
}

impl<W: Write> Archive<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream.write_all(bytes)?;
        self.digest.update(bytes);
        Ok(())
    }
}

impl<R: Read> Archive<R> {
    fn verify_rows(
        mut self,
        binding: Binding,
        key: &CollectionKey,
        expected: Checkpoint,
        version: Version,
    ) -> Result<(), Error> {
        let mut buffer = [0; MAX_SEALED_BYTES];
        for &section in version.sections() {
            let mut cursor = Cursor::default();
            while self
                .read_row(binding, key, &mut cursor, &mut buffer, section)?
                .is_some()
            {}
        }
        self.check_end(expected)
    }
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.stream.read_exact(bytes)?;
        self.digest.update(bytes);
        Ok(())
    }

    fn check_header(&mut self, binding: Binding, key: &CollectionKey) -> Result<Version, Error> {
        let mut header = [0; HEADER_BYTES];
        self.read(&mut header)?;
        let version = if header.starts_with(&HISTORY_FORMAT) {
            Version::History
        } else {
            Version::CurrentOnly
        };
        if header != binding.header(key, version)? {
            return Err(Error::WrongBinding);
        }
        Ok(version)
    }

    fn read_row<'a>(
        &mut self,
        binding: Binding,
        key: &CollectionKey,
        cursor: &mut Cursor,
        buffer: &'a mut [u8; MAX_SEALED_BYTES],
        section: Section,
    ) -> Result<Option<Row<'a>>, Error> {
        let mut length = [0; 2];
        self.read(&mut length)?;
        let length = usize::from(u16::from_le_bytes(length));
        if length == 0 {
            return Ok(None);
        }
        let body = buffer.get_mut(..length).ok_or(Error::InvalidArchive)?;
        let mut id = [0; 16];
        let mut revision = [0; 8];
        self.read(&mut id)?;
        self.read(&mut revision)?;
        self.read(body)?;
        let row = checked_row(
            binding,
            key,
            id,
            i64::from_le_bytes(revision),
            body,
            cursor,
            section,
        )?;
        Ok(Some(row))
    }

    fn check_end(mut self, expected: Checkpoint) -> Result<(), Error> {
        match self.stream.read_exact(&mut [0]) {
            Ok(()) => return Err(Error::InvalidArchive),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(error.into()),
        }
        if self.checkpoint() != expected {
            return Err(Error::WrongCheckpoint);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::VaultId;

    #[test]
    fn snapshot_verifies_exact_checkpoint_and_authenticates_each_row() {
        let collection = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let binding = Binding {
            collection,
            resource: ResourceId([4; 16]),
            destination: [5; 32],
        };
        let id = [6; 16];
        let row = database_record::Context {
            resource: binding.resource,
            record: RecordId(id),
            revision: 3,
        };
        let body = database_record::seal(&key, row, b"synthetic database value").unwrap();
        let mut bytes = binding.header(&key, Version::CurrentOnly).unwrap().to_vec();
        let row_bytes = {
            let mut encoded = (body.len() as u16).to_le_bytes().to_vec();
            encoded.extend(id);
            encoded.extend(3i64.to_le_bytes());
            encoded.extend(&body);
            encoded
        };
        bytes.extend(&row_bytes);
        bytes.extend([0; 2]);
        let digest = |bytes: &[u8]| Checkpoint(Sha256::digest(bytes).into());
        let expected = digest(&bytes);
        verify(bytes.as_slice(), binding, &key, expected).unwrap();
        assert!(verify(&bytes[..bytes.len() - 1], binding, &key, expected).is_err());
        let other_binding = Binding {
            destination: [7; 32],
            ..binding
        };
        assert!(matches!(
            verify(bytes.as_slice(), other_binding, &key, expected),
            Err(Error::WrongBinding)
        ));
        let alternate_key = CollectionKey::generate(collection).unwrap();
        assert!(matches!(
            verify(bytes.as_slice(), binding, &alternate_key, expected),
            Err(Error::Ciphertext(_))
        ));
        let mut omitted = binding.header(&key, Version::CurrentOnly).unwrap().to_vec();
        omitted.extend([0; 2]);
        assert!(matches!(
            verify(omitted.as_slice(), binding, &key, expected),
            Err(Error::WrongCheckpoint)
        ));
        let duplicate = [&bytes[..bytes.len() - 2], row_bytes.as_slice(), &[0; 2]].concat();
        assert!(matches!(
            verify(duplicate.as_slice(), binding, &key, digest(&duplicate)),
            Err(Error::InvalidArchive)
        ));
        let last_body_byte = bytes.len() - 3;
        bytes[last_body_byte] ^= 1;
        assert!(matches!(
            verify(bytes.as_slice(), binding, &key, digest(&bytes)),
            Err(Error::Ciphertext(_))
        ));
        bytes[last_body_byte] ^= 1;
        bytes.push(0);
        assert!(matches!(
            verify(bytes.as_slice(), binding, &key, digest(&bytes)),
            Err(Error::InvalidArchive)
        ));
    }
}
