//! Authenticated boundary of the roots retained by a collection.

use std::num::NonZeroU64;

use chacha20poly1305::AeadInOut;
use rusqlite::{Connection, OptionalExtension};

use super::{
    commit_record::{Head, id_bytes},
    envelope::{CollectionKey, collection_context},
    manifest::ManifestId,
    sqlite::{Error, read_record},
};

const DOMAIN: &[u8; 8] = b"MXHST\0\x01\0";
const RULE_DOMAIN: &[u8; 8] = b"MXRET\0\x01\0";
const RULE_PAYLOAD_BYTES: usize = 16;
const RULE_RECORD_BYTES: usize = 24 + RULE_PAYLOAD_BYTES + 16;
const HEAD_BYTES: usize = 8 + 32;
const PAYLOAD_BYTES: usize = HEAD_BYTES * 2;
const RECORD_BYTES: usize = 24 + PAYLOAD_BYTES + 16;

pub(super) fn initialize(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch(&format!(
        "CREATE TABLE history_retention (
            id INTEGER PRIMARY KEY CHECK(id=1),
            body BLOB NOT NULL CHECK(length(body)={RECORD_BYTES})
        ) STRICT;"
    ))?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetentionRule {
    pub revision: u64,
    pub minimum_revisions: Option<NonZeroU64>,
}

impl RetentionRule {
    /// The owner approved keeping all history. The untouched default has no
    /// minimum either, but nobody asked for that.
    pub fn keeps_all(&self) -> bool {
        self.revision != 0 && self.minimum_revisions.is_none()
    }
}

pub(super) fn initialize_rule(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch(&format!(
        "CREATE TABLE history_rule (
            id INTEGER PRIMARY KEY CHECK(id=1),
            body BLOB NOT NULL CHECK(length(body)={RULE_RECORD_BYTES})
        ) STRICT;"
    ))?;
    Ok(())
}

pub(super) fn rule(connection: &Connection, key: &CollectionKey) -> Result<RetentionRule, Error> {
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?1) FROM history_rule WHERE id=1",
            [RULE_RECORD_BYTES as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sealed) = sealed else {
        return Ok(RetentionRule::default());
    };
    let body = open_payload::<RULE_PAYLOAD_BYTES>(key, RULE_DOMAIN, &sealed)?;
    let revision = u64::from_le_bytes(field(&body, 0)?);
    let minimum = u64::from_le_bytes(field(&body, 8)?);
    if revision == 0 || minimum > i64::MAX as u64 {
        return Err(Error::InvalidRecord);
    }
    Ok(RetentionRule {
        revision,
        minimum_revisions: NonZeroU64::new(minimum),
    })
}

pub(super) fn change_rule(
    connection: &Connection,
    key: &CollectionKey,
    expected: RetentionRule,
    minimum_revisions: Option<NonZeroU64>,
) -> Result<RetentionRule, Error> {
    if rule(connection, key)? != expected || expected.minimum_revisions == minimum_revisions {
        return Err(Error::Conflict);
    }
    let revision = expected
        .revision
        .checked_add(1)
        .ok_or(Error::InvalidRecord)?;
    let minimum = minimum_revisions.map_or(0, NonZeroU64::get);
    if minimum > i64::MAX as u64 {
        return Err(Error::InvalidRecord);
    }
    let mut payload = [0; RULE_PAYLOAD_BYTES];
    payload[..8].copy_from_slice(&revision.to_le_bytes());
    payload[8..].copy_from_slice(&minimum.to_le_bytes());
    let sealed = seal_payload(key, RULE_DOMAIN, &mut payload)?;
    connection.execute(
        "INSERT INTO history_rule(id,body) VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET body=excluded.body",
        [&sealed[..]],
    )?;
    Ok(RetentionRule {
        revision,
        minimum_revisions,
    })
}

fn aad(key: &CollectionKey, domain: &[u8; 8]) -> [u8; 56] {
    let mut aad = [0; 56];
    aad[..8].copy_from_slice(domain);
    aad[8..].copy_from_slice(&collection_context(key.identity()));
    aad
}

pub(super) fn first_retained(connection: &Connection, key: &CollectionKey) -> Result<u64, Error> {
    let raw: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?1) FROM history_retention WHERE id=1",
            [RECORD_BYTES as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(1);
    };
    let payload = open_payload::<PAYLOAD_BYTES>(key, DOMAIN, &raw)?;
    let first = decode_head(&payload[..HEAD_BYTES])?;
    let reviewed = decode_head(&payload[HEAD_BYTES..])?;
    if first.sequence <= 1
        || first.sequence > reviewed.sequence
        || read_record(connection, key, first.sequence)?.0 != first.root
        || read_record(connection, key, reviewed.sequence)?.0 != reviewed.root
    {
        return Err(Error::InvalidRecord);
    }
    Ok(first.sequence)
}

pub(super) fn record(
    connection: &Connection,
    key: &CollectionKey,
    first: Head,
    reviewed: Head,
) -> Result<(), Error> {
    let mut payload = [0; PAYLOAD_BYTES];
    encode_head(first, &mut payload[..HEAD_BYTES]);
    encode_head(reviewed, &mut payload[HEAD_BYTES..]);
    let body = seal_payload(key, DOMAIN, &mut payload)?;
    connection.execute(
        "INSERT INTO history_retention(id,body) VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET body=excluded.body",
        [&body[..]],
    )?;
    Ok(())
}

fn open_payload<const N: usize>(
    key: &CollectionKey,
    domain: &[u8; 8],
    sealed: &[u8],
) -> Result<[u8; N], Error> {
    if sealed.len() != 24 + N + 16 {
        return Err(Error::InvalidRecord);
    }
    let nonce: [u8; 24] = field(sealed, 0)?;
    let mut payload: [u8; N] = field(sealed, 24)?;
    let tag: [u8; 16] = field(sealed, 24 + N)?;
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &aad(key, domain),
            payload.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    Ok(payload)
}

fn seal_payload(
    key: &CollectionKey,
    domain: &[u8; 8],
    payload: &mut [u8],
) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let tag = key
        .cipher()
        .encrypt_inout_detached(&nonce.into(), &aad(key, domain), (&mut *payload).into())
        .map_err(|_| Error::InvalidRecord)?;
    let mut body = Vec::with_capacity(24 + payload.len() + 16);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(payload);
    body.extend_from_slice(&tag);
    Ok(body)
}

fn encode_head(head: Head, bytes: &mut [u8]) {
    bytes[..8].copy_from_slice(&head.sequence.to_le_bytes());
    bytes[8..].copy_from_slice(&id_bytes(head.root));
}

fn decode_head(bytes: &[u8]) -> Result<Head, Error> {
    Ok(Head {
        sequence: u64::from_le_bytes(field(bytes, 0)?),
        root: ManifestId {
            directory: field(bytes, 8)?,
            revision: field(bytes, 24)?,
        },
    })
}

fn field<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], Error> {
    bytes
        .get(start..start + N)
        .and_then(|field| field.try_into().ok())
        .ok_or(Error::InvalidRecord)
}
