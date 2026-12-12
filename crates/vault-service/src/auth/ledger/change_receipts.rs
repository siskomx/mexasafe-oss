//! Sealed restore and delete receipts bound to one Windows sign-in.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::storage::{envelope::CollectionIdentity, sqlite::CommitFingerprint};
use vault_protocol::{
    RequestId, ResourceId, SessionId, VaultId, VersionId, broker::restore::State,
};
#[cfg(any(windows, test))]
use zeroize::Zeroizing;

#[cfg(any(windows, test))]
use super::record::seal_payload;
use super::{
    Error, Ledger,
    export_receipts::{ReceiptOwner, context},
    record::{SEALED_RECORD_OVERHEAD, open_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS change_receipts (
        ticket BLOB PRIMARY KEY CHECK(length(ticket)=16), body BLOB NOT NULL, proof BLOB
    ) STRICT, WITHOUT ROWID;
";
pub(super) const ADD_PROOF: &str = "ALTER TABLE change_receipts ADD COLUMN proof BLOB;";
const HEADER: [u8; 8] = *b"MXCHRC\x01\0";
const PROOF: [u8; 8] = *b"MXCHPF\x01\0";
#[cfg(any(windows, test))]
const MAX_RECEIPTS: i64 = 65_536;
const PAYLOAD_BYTES: usize = 36 + 16 + 16 + 16 + 1 + 1 + 16;
const PROOF_BYTES: usize = 16 + 16 + 8 + 32 + 16 + 16 + 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Restore,
    RestoreDeleted,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub ticket: RequestId,
    pub vault: VaultId,
    pub owner: ReceiptOwner,
    pub resource: ResourceId,
    pub base: VersionId,
    pub retained: Option<VersionId>,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitEvidence {
    pub fingerprint: CommitFingerprint,
    pub version: VersionId,
    pub session: SessionId,
    pub audit_admission: i64,
}

impl CommitEvidence {
    fn valid(self, binding: Binding) -> bool {
        let scope = self.fingerprint.scope;
        scope.vault == binding.vault
            && ![
                scope.collection,
                scope.key_id,
                self.version.0,
                self.session.0,
            ]
            .contains(&[0; 16])
            && (1..=i64::MAX as u64).contains(&self.fingerprint.sequence)
            && self.audit_admission > 0
            && (binding.kind != Kind::Delete || self.version == binding.base)
    }
}

impl Binding {
    fn valid(self) -> bool {
        self.owner.valid()
            && ![self.ticket.0, self.resource.0, self.base.0].contains(&[0; 16])
            && match (self.kind, self.retained) {
                (Kind::Delete, None) => true,
                (Kind::Restore, Some(version)) => version.0 != [0; 16] && version != self.base,
                (Kind::RestoreDeleted, Some(version)) => version.0 != [0; 16],
                _ => false,
            }
    }
}

impl Ledger {
    #[cfg(windows)]
    pub(super) fn bind_change_commit(
        &self,
        binding: Binding,
        proof: CommitEvidence,
    ) -> Result<(), Error> {
        self.require_change_binding(binding)?;
        if !proof.valid(binding) {
            return Err(Error::InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if self.read_change_receipt(&tx, binding.vault, binding.ticket)?
            != Some((binding, State::Pending(binding.ticket)))
        {
            return Err(Error::InvalidRecord);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(PROOF_BYTES));
        bytes.extend(proof.fingerprint.scope.collection);
        bytes.extend(proof.fingerprint.scope.key_id);
        bytes.extend(proof.fingerprint.sequence.to_le_bytes());
        bytes.extend(proof.fingerprint.digest);
        bytes.extend(proof.version.0);
        bytes.extend(proof.session.0);
        bytes.extend(proof.audit_admission.to_le_bytes());
        let body = seal_payload(&self.key, PROOF, &proof_context(binding), bytes)?;
        if tx.execute(
            "UPDATE change_receipts SET proof=?2 WHERE ticket=?1 AND proof IS NULL",
            params![binding.ticket.0, body],
        )? != 1
        {
            return Err(Error::InvalidRecord);
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// The caller must supply the exact receipt recovered under its verified owner.
    pub fn observed_change_commit(
        &self,
        binding: Binding,
    ) -> Result<Option<CommitEvidence>, Error> {
        self.require_change_binding(binding)?;
        let snapshot = self.connection.unchecked_transaction()?;
        if !self
            .read_change_receipt(&snapshot, binding.vault, binding.ticket)?
            .is_some_and(|(stored, state)| {
                stored == binding && matches!(state, State::Pending(_) | State::Unconfirmed)
            })
        {
            return Ok(None);
        }
        self.read_change_commit(&snapshot, binding)
    }

    fn read_change_commit(
        &self,
        connection: &rusqlite::Connection,
        binding: Binding,
    ) -> Result<Option<CommitEvidence>, Error> {
        let body: Option<Vec<u8>> = connection.query_row(
            "SELECT substr(proof,1,?2) FROM change_receipts WHERE ticket=?1",
            params![
                binding.ticket.0,
                (SEALED_RECORD_OVERHEAD + PROOF_BYTES + 1) as i64
            ],
            |row| row.get(0),
        )?;
        let Some(body) = body else { return Ok(None) };
        let bytes = open_payload(&self.key, PROOF, &proof_context(binding), &body)?;
        let bytes: &[u8; PROOF_BYTES] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidRecord)?;
        let proof = CommitEvidence {
            fingerprint: CommitFingerprint {
                scope: CollectionIdentity {
                    vault: binding.vault,
                    collection: bytes[..16].try_into().unwrap(),
                    key_id: bytes[16..32].try_into().unwrap(),
                },
                sequence: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
                digest: bytes[40..72].try_into().unwrap(),
            },
            version: VersionId(bytes[72..88].try_into().unwrap()),
            session: SessionId(bytes[88..104].try_into().unwrap()),
            audit_admission: i64::from_le_bytes(bytes[104..].try_into().unwrap()),
        };
        if !proof.valid(binding) {
            return Err(Error::InvalidRecord);
        }
        Ok(Some(proof))
    }

    #[cfg(any(windows, test))]
    pub(super) fn insert_change_receipt(
        &self,
        tx: &Transaction<'_>,
        binding: Binding,
    ) -> Result<(), Error> {
        self.require_change_binding(binding)?;
        let count: i64 =
            tx.query_row("SELECT count(*) FROM change_receipts", [], |row| row.get(0))?;
        if count >= MAX_RECEIPTS {
            return Err(Error::AuditCapacity);
        }
        let body = self.seal_change_receipt(binding, State::Pending(binding.ticket))?;
        if tx.execute(
            "INSERT INTO change_receipts(ticket,body) VALUES(?1,?2) ON CONFLICT(ticket) DO NOTHING",
            params![binding.ticket.0, body],
        )? != 1
        {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(super) fn update_change_receipt(
        &self,
        tx: &Transaction<'_>,
        binding: Binding,
        state: State,
    ) -> Result<(), Error> {
        self.require_change_binding(binding)?;
        if matches!(state, State::Pending(_)) {
            return Err(Error::InvalidRecord);
        }
        if self.read_change_receipt(tx, binding.vault, binding.ticket)?
            != Some((binding, State::Pending(binding.ticket)))
        {
            return Err(Error::InvalidRecord);
        }
        self.replace_change_receipt(tx, binding, state)
    }

    #[cfg(windows)]
    pub(super) fn confirm_change_receipt(
        &self,
        tx: &Transaction<'_>,
        binding: Binding,
        proof: CommitEvidence,
    ) -> Result<bool, Error> {
        self.require_change_binding(binding)?;
        let Some((stored, state)) = self.read_change_receipt(tx, binding.vault, binding.ticket)?
        else {
            return Err(Error::InvalidRecord);
        };
        if stored != binding || self.read_change_commit(tx, binding)? != Some(proof) {
            return Err(Error::InvalidRecord);
        }
        if state == State::Committed(proof.version) {
            return Ok(false);
        }
        if !matches!(state, State::Pending(_) | State::Unconfirmed) {
            return Err(Error::InvalidRecord);
        }
        self.replace_change_receipt(tx, binding, State::Committed(proof.version))?;
        Ok(true)
    }

    #[cfg(any(windows, test))]
    fn replace_change_receipt(
        &self,
        tx: &Transaction<'_>,
        binding: Binding,
        state: State,
    ) -> Result<(), Error> {
        let body = self.seal_change_receipt(binding, state)?;
        if tx.execute(
            "UPDATE change_receipts SET body=?2 WHERE ticket=?1",
            params![binding.ticket.0, body],
        )? != 1
        {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    pub fn observed_change_receipt(
        &self,
        vault: VaultId,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<(Binding, State)>, Error> {
        if vault != self.key.vault || ticket.0 == [0; 16] || !owner.valid() {
            return Err(Error::InvalidRecord);
        }
        Ok(self
            .read_change_receipt(&self.connection, vault, ticket)?
            .filter(|(binding, _)| binding.owner == owner)
            .map(|(binding, state)| {
                (
                    binding,
                    if matches!(state, State::Pending(_)) {
                        State::Unconfirmed
                    } else {
                        state
                    },
                )
            }))
    }

    pub fn retire_change_receipt(&self, vault: VaultId, ticket: RequestId) -> Result<(), Error> {
        if vault != self.key.vault || ticket.0 == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        match self.read_change_receipt(&tx, vault, ticket)? {
            None => return Ok(()),
            Some((_, State::Pending(_) | State::Unconfirmed)) => return Err(Error::InvalidRecord),
            Some((_, State::Committed(_) | State::Failed | State::Declined)) => {}
        }
        if tx.execute("DELETE FROM change_receipts WHERE ticket=?1", [ticket.0])? != 1 {
            return Err(Error::InvalidRecord);
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    fn require_change_binding(&self, binding: Binding) -> Result<(), Error> {
        if binding.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        if !binding.valid() {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn seal_change_receipt(&self, binding: Binding, state: State) -> Result<Vec<u8>, Error> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(PAYLOAD_BYTES));
        bytes.extend(binding.owner.encode());
        bytes.extend(binding.resource.0);
        bytes.extend(binding.base.0);
        bytes.extend(binding.retained.map_or([0; 16], |version| version.0));
        bytes.push(match binding.kind {
            Kind::Restore => 1,
            Kind::RestoreDeleted => 2,
            Kind::Delete => 3,
        });
        let (tag, version) = match state {
            State::Pending(ticket) if ticket == binding.ticket => (1, [0; 16]),
            State::Committed(version)
                if version.0 != [0; 16]
                    && (binding.kind != Kind::Delete || version == binding.base) =>
            {
                (2, version.0)
            }
            State::Declined => (3, [0; 16]),
            State::Failed => (4, [0; 16]),
            State::Unconfirmed => (5, [0; 16]),
            _ => return Err(Error::InvalidRecord),
        };
        bytes.push(tag);
        bytes.extend(version);
        seal_payload(
            &self.key,
            HEADER,
            &context(binding.vault, binding.ticket),
            bytes,
        )
    }

    fn read_change_receipt(
        &self,
        connection: &rusqlite::Connection,
        vault: VaultId,
        ticket: RequestId,
    ) -> Result<Option<(Binding, State)>, Error> {
        let body: Option<Vec<u8>> = connection
            .query_row(
                "SELECT substr(body,1,?2) FROM change_receipts WHERE ticket=?1",
                params![
                    ticket.0,
                    (SEALED_RECORD_OVERHEAD + PAYLOAD_BYTES + 1) as i64
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(body) = body else { return Ok(None) };
        let bytes = open_payload(&self.key, HEADER, &context(vault, ticket), &body)?;
        let bytes: &[u8; PAYLOAD_BYTES] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidRecord)?;
        let kind = match bytes[84] {
            1 => Kind::Restore,
            2 => Kind::RestoreDeleted,
            3 => Kind::Delete,
            _ => return Err(Error::InvalidRecord),
        };
        let retained = VersionId(bytes[68..84].try_into().unwrap());
        let binding = Binding {
            ticket,
            vault,
            owner: ReceiptOwner::decode(bytes[..36].try_into().unwrap()),
            resource: ResourceId(bytes[36..52].try_into().unwrap()),
            base: VersionId(bytes[52..68].try_into().unwrap()),
            retained: (retained.0 != [0; 16]).then_some(retained),
            kind,
        };
        self.require_change_binding(binding)?;
        let version = VersionId(bytes[86..].try_into().unwrap());
        let state = match (bytes[85], version.0 == [0; 16]) {
            (1, true) => State::Pending(ticket),
            (2, false) if kind != Kind::Delete || version == binding.base => {
                State::Committed(version)
            }
            (3, true) => State::Declined,
            (4, true) => State::Failed,
            (5, true) => State::Unconfirmed,
            _ => return Err(Error::InvalidRecord),
        };
        Ok(Some((binding, state)))
    }
}

fn proof_context(binding: Binding) -> [u8; 40] {
    let mut aad = [0; 40];
    aad[..8].copy_from_slice(&PROOF);
    aad[8..].copy_from_slice(&context(binding.vault, binding.ticket));
    aad
}
