//! Authenticated, ordered history of hardware-approved native policy edits.

use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use vault_core::policy::PrincipalId;
use vault_protocol::broker::protected_policy::{Edit, EditAction, EditRequest};
use zeroize::Zeroizing;

use super::{Error, Ledger, LedgerKey, record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload}};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS protected_policy_edits (
        revision INTEGER NOT NULL CHECK(revision>0),
        part INTEGER NOT NULL CHECK(part>=0 AND part<6),
        parts INTEGER NOT NULL CHECK(parts>part AND parts<=6),
        body BLOB NOT NULL,
        PRIMARY KEY(revision,part)
    ) STRICT, WITHOUT ROWID;
";
pub(super) const RESTORED_BASELINE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS restored_protected_policy (
        id INTEGER PRIMARY KEY CHECK(id=1),
        body BLOB NOT NULL
    ) STRICT;
";
const HEADER: [u8; 8] = *b"MXPOL\0\x01\0";
const PART_BYTES: usize = 1024;
const MAX_PARTS: usize = 6;
const MAX_REVISIONS: i64 = 4096;
const MAX_BODY_BYTES: usize = PART_BYTES + SEALED_RECORD_OVERHEAD;

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod restored_baseline;

#[derive(Debug)]
pub(crate) struct ProtectedPolicyEdit {
    pub(crate) baseline: [u8; 32],
    pub(crate) previous: [u8; 32],
    pub(crate) actor: PrincipalId,
    /// Collection, generation and resource IDs, all allocated by the service.
    pub(crate) new_folder: [[u8; 16]; 3],
    pub(crate) request: Vec<u8>,
}

impl ProtectedPolicyEdit {
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mexasafe protected policy journal edit v1\0");
        hash.update(self.encode());
        hash.finalize().into()
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(128 + self.request.len()));
        bytes.extend_from_slice(&self.baseline);
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&self.actor.0);
        for id in self.new_folder {
            bytes.extend_from_slice(&id);
        }
        bytes.extend_from_slice(&self.request);
        bytes
    }

    fn decode(bytes: &[u8], key: &LedgerKey) -> Result<Self, Error> {
        let (baseline, rest) = bytes.split_first_chunk::<32>().ok_or(Error::InvalidRecord)?;
        let (previous, rest) = rest.split_first_chunk::<32>().ok_or(Error::InvalidRecord)?;
        let (actor, rest) = rest.split_first_chunk::<16>().ok_or(Error::InvalidRecord)?;
        let (collection, rest) = rest.split_first_chunk::<16>().ok_or(Error::InvalidRecord)?;
        let (generation, rest) = rest.split_first_chunk::<16>().ok_or(Error::InvalidRecord)?;
        let (anchor, request) = rest.split_first_chunk::<16>().ok_or(Error::InvalidRecord)?;
        let edit = Self {
            baseline: *baseline,
            previous: *previous,
            actor: PrincipalId(*actor),
            new_folder: [*collection, *generation, *anchor],
            request: request.to_vec(),
        };
        edit.validate(key)?;
        Ok(edit)
    }

    fn validate(&self, key: &LedgerKey) -> Result<(), Error> {
        let (_, request) = EditRequest::decode(&self.request).map_err(|_| Error::InvalidRecord)?;
        let EditAction::Start(edit) = request.action else {
            return Err(Error::InvalidRecord);
        };
        let allocation_matches = if matches!(edit, Edit::AddFolder { .. }) {
            self.new_folder.iter().all(|id| *id != [0; 16])
                && self.new_folder[0] != self.new_folder[1]
                && self.new_folder[0] != self.new_folder[2]
                && self.new_folder[1] != self.new_folder[2]
        } else {
            self.new_folder == [[0; 16]; 3]
        };
        if request.vault != key.vault || self.baseline == [0; 32]
            || self.actor.0 == [0; 16] || !allocation_matches
        {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }
}

impl Ledger {
    pub(crate) fn protected_policy_edits(&self) -> Result<Vec<ProtectedPolicyEdit>, Error> {
        read_edits(&self.connection, &self.key)
    }

    pub(crate) fn append_protected_policy_edit(&self, edit: &ProtectedPolicyEdit) -> Result<(), Error> {
        edit.validate(&self.key)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let edits = read_edits(&tx, &self.key)?;
        if edits.last().is_some_and(|last| last.baseline != edit.baseline)
            || edits.last().map_or([0; 32], ProtectedPolicyEdit::digest) != edit.previous
        {
            return Err(Error::ApprovalMismatch);
        }
        let revision = edits.len() as i64 + 1;
        let body = edit.encode();
        let chunks = body.chunks(PART_BYTES);
        let parts = chunks.len();
        if revision > MAX_REVISIONS || parts > MAX_PARTS {
            return Err(Error::AuditCapacity);
        }
        for (part, bytes) in chunks.enumerate() {
            let sealed = seal_payload(
                &self.key, HEADER, &binding(&self.key, revision, part, parts),
                Zeroizing::new(bytes.to_vec()),
            )?;
            tx.execute(
                "INSERT INTO protected_policy_edits(revision,part,parts,body) VALUES (?1,?2,?3,?4)",
                params![revision, part as i64, parts as i64, sealed],
            )?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }
}

fn read_edits(connection: &Connection, key: &LedgerKey) -> Result<Vec<ProtectedPolicyEdit>, Error> {
    let mut select = connection.prepare(
        "SELECT revision, part, parts, substr(body,1,?1) FROM protected_policy_edits ORDER BY revision,part",
    )?;
    let mut rows = select.query([(MAX_BODY_BYTES + 1) as i64])?;
    let mut edits: Vec<ProtectedPolicyEdit> = Vec::new();
    let mut body = Zeroizing::new(Vec::new());
    let mut part = 0;
    let mut parts = 0;
    while let Some(row) = rows.next()? {
        let revision: i64 = row.get(0)?;
        let index = usize::from(row.get::<_, u8>(1)?);
        let count = usize::from(row.get::<_, u8>(2)?);
        let sealed: Vec<u8> = row.get(3)?;
        if revision > MAX_REVISIONS || revision != edits.len() as i64 + 1
            || index != part || index >= count || count > MAX_PARTS
            || (index != 0 && count != parts) || sealed.len() > MAX_BODY_BYTES
        {
            return Err(Error::InvalidRecord);
        }
        parts = count;
        let bytes = open_payload(key, HEADER, &binding(key, revision, part, parts), &sealed)?;
        if bytes.is_empty() || (part + 1 != parts && bytes.len() != PART_BYTES) {
            return Err(Error::InvalidRecord);
        }
        body.extend_from_slice(&bytes);
        part += 1;
        if part == parts {
            let edit = ProtectedPolicyEdit::decode(&body, key)?;
            if edits.last().is_some_and(|last| last.baseline != edit.baseline)
                || edits.last().map_or([0; 32], ProtectedPolicyEdit::digest) != edit.previous
            {
                return Err(Error::Authentication);
            }
            edits.push(edit);
            body.clear();
            part = 0;
        }
    }
    if part != 0 {
        return Err(Error::InvalidRecord);
    }
    Ok(edits)
}

fn binding(key: &LedgerKey, revision: i64, part: usize, parts: usize) -> [u8; 26] {
    let mut bytes = [0; 26];
    bytes[..16].copy_from_slice(&key.vault.0);
    bytes[16..24].copy_from_slice(&revision.to_le_bytes());
    bytes[24] = part as u8;
    bytes[25] = parts as u8;
    bytes
}
