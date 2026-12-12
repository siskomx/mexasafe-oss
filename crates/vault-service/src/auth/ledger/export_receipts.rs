//! Authenticated export receipts for one Windows logon.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::policy::PrincipalId;
use vault_protocol::{RequestId, ResourceId, VaultId, VersionId, broker::export::State};
use zeroize::Zeroizing;

use super::{
    Error, Ledger,
    record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE export_receipts (
        ticket BLOB PRIMARY KEY CHECK(length(ticket)=16), body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXEXRC\x01\0";
const MAX_RECEIPTS: i64 = 65_536;
const PAYLOAD_BYTES: usize = 16 + 8 + 4 + 8 + 16 + 16 + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptOwner {
    pub principal: PrincipalId,
    pub logon: u64,
    pub windows_session: u32,
    /// Windows logon timestamp prevents a reused boot-local logon LUID from matching.
    pub logon_started: i64,
}

impl ReceiptOwner {
    pub(super) fn valid(self) -> bool {
        self.principal.0 != [0; 16] && self.windows_session != 0 && self.logon_started > 0
    }

    pub(super) fn encode(self) -> [u8; 36] {
        let mut bytes = [0; 36];
        bytes[..16].copy_from_slice(&self.principal.0);
        bytes[16..24].copy_from_slice(&self.logon.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.windows_session.to_le_bytes());
        bytes[28..].copy_from_slice(&self.logon_started.to_le_bytes());
        bytes
    }

    pub(super) fn decode(bytes: &[u8; 36]) -> Self {
        Self {
            principal: PrincipalId(bytes[..16].try_into().unwrap()),
            logon: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            windows_session: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            logon_started: i64::from_le_bytes(bytes[28..].try_into().unwrap()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptBinding {
    pub ticket: RequestId,
    pub vault: VaultId,
    pub owner: ReceiptOwner,
    pub resource: ResourceId,
    pub version: VersionId,
}

impl Ledger {
    /// Reserve the ticket before any export can publish bytes.
    pub fn begin_export_receipt(&self, binding: ReceiptBinding) -> Result<(), Error> {
        self.check_receipt_key(binding.vault, binding.ticket, binding.owner)?;
        if [binding.resource.0, binding.version.0].contains(&[0; 16]) {
            return Err(Error::InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let count: i64 =
            tx.query_row("SELECT count(*) FROM export_receipts", [], |row| row.get(0))?;
        if count >= MAX_RECEIPTS {
            return Err(Error::AuditCapacity);
        }
        let body = self.seal_receipt(binding, State::Pending)?;
        if tx.execute(
            "INSERT INTO export_receipts(ticket,body) VALUES(?1,?2) ON CONFLICT(ticket) DO NOTHING",
            params![binding.ticket.0, body],
        )? != 1
        {
            return Err(Error::InvalidRecord);
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// Finalize only the reserved, matching attempt. A terminal receipt is immutable.
    pub fn complete_export_receipt(
        &self,
        binding: ReceiptBinding,
        state: State,
    ) -> Result<(), Error> {
        self.check_receipt_key(binding.vault, binding.ticket, binding.owner)?;
        if state == State::Pending {
            return Err(Error::InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let previous = self.read_export_receipt(&tx, binding.vault, binding.ticket)?;
        if previous != Some((binding, State::Pending)) {
            return Err(Error::InvalidRecord);
        }
        let body = self.seal_receipt(binding, state)?;
        if tx.execute(
            "UPDATE export_receipts SET body=?2 WHERE ticket=?1",
            params![binding.ticket.0, body],
        )? != 1
        {
            return Err(Error::InvalidRecord);
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// Query a durable receipt. A reservation alone is always unconfirmed.
    pub fn observed_export_receipt(
        &self,
        vault: VaultId,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<State>, Error> {
        self.check_receipt_key(vault, ticket, owner)?;
        Ok(self
            .read_export_receipt(&self.connection, vault, ticket)?
            .filter(|(binding, _)| binding.owner == owner)
            .map(|(_, state)| {
                if state == State::Pending {
                    State::Unconfirmed
                } else {
                    state
                }
            }))
    }

    /// Retire one confirmed terminal receipt during quiesced maintenance.
    /// The audit journal and unresolved receipts remain available.
    pub fn retire_export_receipt(&self, vault: VaultId, ticket: RequestId) -> Result<(), Error> {
        self.check_receipt_address(vault, ticket)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        match self.read_export_receipt(&tx, vault, ticket)? {
            None => return Ok(()),
            Some((_, State::Pending | State::Unconfirmed)) => return Err(Error::InvalidRecord),
            Some((_, State::Exported | State::Failed | State::Declined)) => {}
        }
        if tx.execute("DELETE FROM export_receipts WHERE ticket=?1", [ticket.0])? != 1 {
            return Err(Error::InvalidRecord);
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    fn check_receipt_address(&self, vault: VaultId, ticket: RequestId) -> Result<(), Error> {
        if vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        if ticket.0 == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    fn check_receipt_key(
        &self,
        vault: VaultId,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<(), Error> {
        self.check_receipt_address(vault, ticket)?;
        if !owner.valid() {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    fn seal_receipt(&self, binding: ReceiptBinding, state: State) -> Result<Vec<u8>, Error> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(PAYLOAD_BYTES));
        bytes.extend(binding.owner.encode());
        bytes.extend(binding.resource.0);
        bytes.extend(binding.version.0);
        bytes.push(match state {
            State::Pending => 1,
            State::Exported => 2,
            State::Declined => 3,
            State::Failed => 4,
            State::Unconfirmed => 5,
        });
        seal_payload(
            &self.key,
            HEADER,
            &context(binding.vault, binding.ticket),
            bytes,
        )
    }

    fn read_export_receipt(
        &self,
        connection: &rusqlite::Connection,
        vault: VaultId,
        ticket: RequestId,
    ) -> Result<Option<(ReceiptBinding, State)>, Error> {
        let body: Option<Vec<u8>> = connection
            .query_row(
                "SELECT substr(body,1,?2) FROM export_receipts WHERE ticket=?1",
                params![
                    ticket.0,
                    (SEALED_RECORD_OVERHEAD + PAYLOAD_BYTES + 1) as i64
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(body) = body else { return Ok(None) };
        let bytes = open_payload(&self.key, HEADER, &context(vault, ticket), &body)?;
        let [record @ .., state] = bytes.as_slice() else {
            return Err(Error::InvalidRecord);
        };
        let record: &[u8; PAYLOAD_BYTES - 1] =
            record.try_into().map_err(|_| Error::InvalidRecord)?;
        let binding = ReceiptBinding {
            ticket,
            vault,
            owner: ReceiptOwner::decode(record[..36].try_into().unwrap()),
            resource: ResourceId(record[36..52].try_into().unwrap()),
            version: VersionId(record[52..68].try_into().unwrap()),
        };
        self.check_receipt_key(vault, ticket, binding.owner)?;
        if [binding.resource.0, binding.version.0].contains(&[0; 16]) {
            return Err(Error::InvalidRecord);
        }
        let state = match state {
            1 => State::Pending,
            2 => State::Exported,
            3 => State::Declined,
            4 => State::Failed,
            5 => State::Unconfirmed,
            _ => return Err(Error::InvalidRecord),
        };
        Ok(Some((binding, state)))
    }
}

pub(super) fn context(vault: VaultId, ticket: RequestId) -> [u8; 32] {
    let mut context = [0; 32];
    context[..16].copy_from_slice(&vault.0);
    context[16..].copy_from_slice(&ticket.0);
    context
}
