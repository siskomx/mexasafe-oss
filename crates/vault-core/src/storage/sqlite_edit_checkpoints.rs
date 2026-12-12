//! Private, authenticated working copies kept outside the published root.
use std::io::{Read, Write};

use chacha20poly1305::AeadInOut;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use vault_protocol::{ResourceId, VersionId};

use crate::policy::PrincipalId;

use super::{
    envelope::{CollectionKey, ENVELOPE_BYTES, collection_context},
    manifest::Target,
    object,
    sqlite::{Error, load_object},
    sqlite_quota::{self as quota, QuotaKind},
};

const PAYLOAD_BYTES: usize = 16 + 16 + 16 + 16 + 16 + 8 + ENVELOPE_BYTES;
const RECORD_BYTES: usize = 24 + PAYLOAD_BYTES + 16;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Document,
    Workspace,
}

impl Kind {
    fn domain(self) -> &'static [u8; 8] {
        match self {
            Self::Document => b"MXDRF\0\x01\0",
            Self::Workspace => b"MXWRK\0\x01\0",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Self::Document => "edit_checkpoints",
            Self::Workspace => "workspace_checkpoints",
        }
    }
}

pub(super) fn initialize(connection: &Connection, kind: Kind) -> Result<(), Error> {
    connection.execute_batch(&format!(
        "CREATE TABLE {} (
            slot BLOB PRIMARY KEY CHECK(length(slot)=32),
            body BLOB NOT NULL CHECK(length(body)={RECORD_BYTES})
        ) STRICT, WITHOUT ROWID;",
        kind.table()
    ))?;
    Ok(())
}

/// Supplied by the service only after checking the caller and file binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditCheckpointScope {
    pub principal: PrincipalId,
    pub resource: ResourceId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditCheckpoint {
    pub base: VersionId,
    pub id: VersionId,
    pub length: u64,
}

pub(super) struct Record {
    scope: EditCheckpointScope,
    base: VersionId,
    target: Target,
}

impl Record {
    fn info(&self) -> Result<EditCheckpoint, Error> {
        let Target::File {
            version, length, ..
        } = self.target
        else {
            return Err(Error::InvalidRecord);
        };
        Ok(EditCheckpoint {
            base: self.base,
            id: version,
            length,
        })
    }
}

fn slot(kind: Kind, scope: EditCheckpointScope) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(kind.domain());
    digest.update(scope.principal.0);
    digest.update(scope.resource.0);
    digest.finalize().into()
}

fn aad(key: &CollectionKey, kind: Kind, index: &[u8; 32]) -> [u8; 88] {
    let mut aad = [0; 88];
    aad[..8].copy_from_slice(kind.domain());
    aad[8..56].copy_from_slice(&collection_context(key.identity()));
    aad[56..].copy_from_slice(index);
    aad
}

fn seal_record(
    key: &CollectionKey,
    kind: Kind,
    record: &Record,
) -> Result<[u8; RECORD_BYTES], Error> {
    let Target::File {
        object,
        version,
        length,
        key_envelope,
        ..
    } = &record.target
    else {
        return Err(Error::InvalidRecord);
    };
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut sealed = [0; RECORD_BYTES];
    sealed[..24].copy_from_slice(&nonce);
    let body = &mut sealed[24..24 + PAYLOAD_BYTES];
    body[..16].copy_from_slice(&record.scope.principal.0);
    body[16..32].copy_from_slice(&record.scope.resource.0);
    body[32..48].copy_from_slice(&record.base.0);
    body[48..64].copy_from_slice(&object.0);
    body[64..80].copy_from_slice(&version.0);
    body[80..88].copy_from_slice(&length.to_le_bytes());
    body[88..].copy_from_slice(key_envelope);
    let tag = key
        .cipher()
        .encrypt_inout_detached(
            &nonce.into(),
            &aad(key, kind, &slot(kind, record.scope)),
            body.into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    sealed[24 + PAYLOAD_BYTES..].copy_from_slice(&tag);
    Ok(sealed)
}

fn open_record(
    key: &CollectionKey,
    kind: Kind,
    index: &[u8],
    sealed: &[u8],
) -> Result<Record, Error> {
    let index: &[u8; 32] = index.try_into().map_err(|_| Error::InvalidRecord)?;
    if sealed.len() != RECORD_BYTES {
        return Err(Error::InvalidRecord);
    }
    let nonce: [u8; 24] = field(sealed, 0)?;
    let tag: [u8; 16] = field(sealed, 24 + PAYLOAD_BYTES)?;
    let mut body: [u8; PAYLOAD_BYTES] = field(sealed, 24)?;
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &aad(key, kind, index),
            body.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    let scope = EditCheckpointScope {
        principal: PrincipalId(field(&body, 0)?),
        resource: ResourceId(field(&body, 16)?),
    };
    let base = VersionId(field(&body, 32)?);
    let object = ResourceId(field(&body, 48)?);
    let version = VersionId(field(&body, 64)?);
    let length = u64::from_le_bytes(field(&body, 80)?);
    if &slot(kind, scope) != index
        || base.0 == [0; 16]
        || object == scope.resource
        || object.0 == [0; 16]
        || version.0 == [0; 16]
        || version == base
        || length > object::MAX_OBJECT_BYTES
    {
        return Err(Error::InvalidRecord);
    }
    Ok(Record {
        scope,
        base,
        target: Target::File {
            object,
            version,
            length,
            key_envelope: field(&body, 88)?,
            created_at: None,
            last_write_time: None,
        },
    })
}

fn field<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], Error> {
    bytes
        .get(start..start + N)
        .and_then(|field| field.try_into().ok())
        .ok_or(Error::InvalidRecord)
}

fn lookup(
    connection: &Connection,
    key: &CollectionKey,
    kind: Kind,
    scope: EditCheckpointScope,
) -> Result<Option<Record>, Error> {
    let index = slot(kind, scope);
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            &format!(
                "SELECT substr(body,1,?2) FROM {} WHERE slot=?1",
                kind.table()
            ),
            params![&index[..], RECORD_BYTES as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    sealed
        .map(|body| open_record(key, kind, &index, &body))
        .transpose()
}

pub(super) fn current(
    connection: &Connection,
    key: &CollectionKey,
    kind: Kind,
    scope: EditCheckpointScope,
) -> Result<Option<EditCheckpoint>, Error> {
    lookup(connection, key, kind, scope)?
        .map(|record| record.info())
        .transpose()
}

pub(super) fn read(
    connection: &Connection,
    key: &CollectionKey,
    kind: Kind,
    scope: EditCheckpointScope,
    expected: EditCheckpoint,
    output: impl Write,
) -> Result<(), Error> {
    let record = lookup(connection, key, kind, scope)?.ok_or(Error::Conflict)?;
    if record.info()? != expected {
        return Err(Error::Conflict);
    }
    load_object(connection, key, &record.target, output)
}

pub(super) fn stage(
    connection: &Connection,
    key: &CollectionKey,
    kind: Kind,
    scope: EditCheckpointScope,
    base: VersionId,
    length: u64,
    plaintext: impl Read,
) -> Result<EditCheckpoint, Error> {
    let mut object = ResourceId([0; 16]);
    let mut id = VersionId([0; 16]);
    getrandom::fill(&mut object.0).map_err(Error::Entropy)?;
    getrandom::fill(&mut id.0).map_err(Error::Entropy)?;
    if object.0 == [0; 16]
        || object == scope.resource
        || id.0 == [0; 16]
        || id == base
        || base.0 == [0; 16]
    {
        return Err(Error::InvalidRecord);
    }
    if let Some(previous) = lookup(connection, key, kind, scope)? {
        remove(connection, kind, &previous)?;
    }
    quota::add(connection, QuotaKind::Manifest, RECORD_BYTES as u64)?;
    let target = super::sqlite::stage_object(connection, key, object, id, length, plaintext)?;
    let record = Record {
        scope,
        base,
        target,
    };
    connection.execute(
        &format!("INSERT INTO {}(slot,body) VALUES(?1,?2)", kind.table()),
        params![
            &slot(kind, scope)[..],
            &seal_record(key, kind, &record)?[..]
        ],
    )?;
    record.info()
}

pub(super) fn clear(
    connection: &Connection,
    key: &CollectionKey,
    scope: EditCheckpointScope,
    base: VersionId,
) -> Result<(), Error> {
    if let Some(record) = lookup(connection, key, Kind::Document, scope)?
        && record.base == base
    {
        remove(connection, Kind::Document, &record)?;
    }
    Ok(())
}

pub(super) fn clear_workspace(
    connection: &Connection,
    key: &CollectionKey,
    scope: EditCheckpointScope,
    expected: EditCheckpoint,
) -> Result<(), Error> {
    let record = lookup(connection, key, Kind::Workspace, scope)?.ok_or(Error::Conflict)?;
    if record.info()? != expected {
        return Err(Error::Conflict);
    }
    remove(connection, Kind::Workspace, &record)
}

fn remove(connection: &Connection, kind: Kind, record: &Record) -> Result<(), Error> {
    let Target::File {
        object,
        version,
        length,
        ..
    } = record.target
    else {
        return Err(Error::InvalidRecord);
    };
    let args = params![&object.0[..], &version.0[..]];
    let charged: i64 = connection.query_row(
        "SELECT coalesce(sum(length(body)),0) FROM object_parts WHERE object=?1 AND version=?2",
        args,
        |row| row.get(0),
    )?;
    if charged as u64 != object::sealed_length(length).map_err(Error::Object)? {
        return Err(Error::InvalidRecord);
    }
    quota::subtract(connection, QuotaKind::Object, charged)?;
    quota::subtract(connection, QuotaKind::Manifest, RECORD_BYTES as i64)?;
    connection.execute(
        "DELETE FROM object_parts WHERE object=?1 AND version=?2",
        args,
    )?;
    if connection.execute("DELETE FROM objects WHERE object=?1 AND version=?2", args)? != 1 {
        return Err(Error::MissingDependency);
    }
    connection.execute(
        &format!("DELETE FROM {} WHERE slot=?1", kind.table()),
        [&slot(kind, record.scope)[..]],
    )?;
    Ok(())
}

pub(super) fn visit(
    connection: &Connection,
    key: &CollectionKey,
    mut visit: impl FnMut(&Target) -> Result<(), Error>,
) -> Result<(), Error> {
    for kind in [Kind::Document, Kind::Workspace] {
        let mut statement = connection.prepare(&format!(
            "SELECT substr(slot,1,33),substr(body,1,?1) FROM {}",
            kind.table()
        ))?;
        let mut rows = statement.query([RECORD_BYTES as i64 + 1])?;
        while let Some(row) = rows.next()? {
            let index: Vec<u8> = row.get(0)?;
            let sealed: Vec<u8> = row.get(1)?;
            visit(&open_record(key, kind, &index, &sealed)?.target)?;
        }
    }
    Ok(())
}
