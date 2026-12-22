//! Durable interlock between private export, unmount, and policy retirement.

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS protected_folder_releases (
        collection BLOB PRIMARY KEY CHECK(length(collection)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
";

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use windows::{ReleasePhase, ReleaseReceipt};

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod windows {
    use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
    use vault_core::storage::envelope::CollectionIdentity;
    use zeroize::Zeroizing;

    use crate::documents::protected_folder::StopStageIdentity;

    use super::super::{
        Error, Ledger, LedgerKey,
        record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
    };

    const HEADER: [u8; 8] = *b"MXSTOP\x01\0";
    const BODY_BYTES: usize = 125;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum ReleasePhase {
        Reserved,
        Staged(StopStageIdentity),
        Publishing(StopStageIdentity),
        Published(StopStageIdentity),
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct ReleaseReceipt {
        pub(crate) scope: CollectionIdentity,
        pub(crate) stage: [u8; 16],
        pub(crate) path_digest: [u8; 32],
        pub(crate) review: [u8; 32],
        pub(crate) files: u64,
        pub(crate) bytes: u64,
        pub(crate) phase: ReleasePhase,
    }

    impl Ledger {
        pub(crate) fn protected_release(
            &self,
            scope: CollectionIdentity,
        ) -> Result<Option<ReleaseReceipt>, Error> {
            read(&self.connection, &self.key, scope)
        }

        pub(crate) fn reserve_protected_release(
            &self,
            receipt: ReleaseReceipt,
        ) -> Result<(), Error> {
            if receipt.phase != ReleasePhase::Reserved {
                return Err(Error::InvalidRecord);
            }
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
            if read(&tx, &self.key, receipt.scope)?.is_some() {
                return Err(Error::ApprovalMismatch);
            }
            let body = seal(&self.key, receipt)?;
            tx.execute(
                "INSERT INTO protected_folder_releases(collection,body) VALUES(?1,?2)",
                params![receipt.scope.collection, body],
            )?;
            tx.commit().map_err(Error::DurabilityUnknown)
        }

        pub(crate) fn advance_protected_release(
            &self,
            previous: ReleaseReceipt,
            phase: ReleasePhase,
        ) -> Result<ReleaseReceipt, Error> {
            match (previous.phase, phase) {
                (ReleasePhase::Reserved, ReleasePhase::Staged(_)) => (),
                (ReleasePhase::Staged(old), ReleasePhase::Publishing(new))
                | (ReleasePhase::Publishing(old), ReleasePhase::Published(new))
                    if old == new => {}
                _ => return Err(Error::ApprovalMismatch),
            }
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
            if read(&tx, &self.key, previous.scope)? != Some(previous) {
                return Err(Error::ApprovalMismatch);
            }
            let next = ReleaseReceipt { phase, ..previous };
            let body = seal(&self.key, next)?;
            if tx.execute(
                "UPDATE protected_folder_releases SET body=?2 WHERE collection=?1",
                params![next.scope.collection, body],
            )? != 1
            {
                return Err(Error::ApprovalMismatch);
            }
            tx.commit().map_err(Error::DurabilityUnknown)?;
            Ok(next)
        }

        pub(crate) fn clear_abandoned_release(&self, receipt: ReleaseReceipt) -> Result<(), Error> {
            if matches!(receipt.phase, ReleasePhase::Published(_)) {
                return Err(Error::ApprovalMismatch);
            }
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
            if read(&tx, &self.key, receipt.scope)? != Some(receipt) {
                return Err(Error::ApprovalMismatch);
            }
            tx.execute(
                "DELETE FROM protected_folder_releases WHERE collection=?1",
                [receipt.scope.collection],
            )?;
            tx.commit().map_err(Error::DurabilityUnknown)
        }
    }

    fn read(
        connection: &Connection,
        key: &LedgerKey,
        scope: CollectionIdentity,
    ) -> Result<Option<ReleaseReceipt>, Error> {
        let binding = binding(key, scope)?;
        let sealed: Option<Vec<u8>> = connection
            .query_row(
                "SELECT substr(body,1,?2) FROM protected_folder_releases WHERE collection=?1",
                params![
                    scope.collection,
                    (BODY_BYTES + SEALED_RECORD_OVERHEAD + 1) as i64
                ],
                |row| row.get(0),
            )
            .optional()?;
        sealed
            .map(|sealed| {
                let body = open_payload(key, HEADER, &binding, &sealed)?;
                let bytes: &[u8; BODY_BYTES] = body
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::InvalidRecord)?;
                let generation: [u8; 16] = bytes[..16].try_into().expect("generation");
                let stage = bytes[16..32].try_into().expect("stage ID");
                let path_digest = bytes[32..64].try_into().expect("path digest");
                let review = bytes[64..96].try_into().expect("review digest");
                let identity = StopStageIdentity {
                    volume: u32::from_le_bytes(bytes[97..101].try_into().expect("volume ID")),
                    file: u64::from_le_bytes(bytes[101..109].try_into().expect("file ID")),
                };
                let files = u64::from_le_bytes(bytes[109..117].try_into().expect("file count"));
                let size = u64::from_le_bytes(bytes[117..125].try_into().expect("total length"));
                if generation != scope.key_id
                    || stage == [0; 16]
                    || path_digest == [0; 32]
                    || review == [0; 32]
                    || (files == 0 && size != 0)
                {
                    return Err(Error::InvalidRecord);
                }
                let phase = match bytes[96] {
                    0 if identity.volume == 0 && identity.file == 0 => ReleasePhase::Reserved,
                    1 if identity.file != 0 => ReleasePhase::Staged(identity),
                    2 if identity.file != 0 => ReleasePhase::Published(identity),
                    3 if identity.file != 0 => ReleasePhase::Publishing(identity),
                    _ => return Err(Error::InvalidRecord),
                };
                Ok(ReleaseReceipt {
                    scope,
                    stage,
                    path_digest,
                    review,
                    files,
                    bytes: size,
                    phase,
                })
            })
            .transpose()
    }

    fn seal(key: &LedgerKey, receipt: ReleaseReceipt) -> Result<Vec<u8>, Error> {
        let binding = binding(key, receipt.scope)?;
        if receipt.stage == [0; 16] || receipt.path_digest == [0; 32] || receipt.review == [0; 32] {
            return Err(Error::InvalidRecord);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(BODY_BYTES));
        body.extend_from_slice(&receipt.scope.key_id);
        body.extend_from_slice(&receipt.stage);
        body.extend_from_slice(&receipt.path_digest);
        body.extend_from_slice(&receipt.review);
        let (tag, volume, file) = match receipt.phase {
            ReleasePhase::Reserved => (0, 0, 0),
            ReleasePhase::Staged(identity) if identity.file != 0 => {
                (1, identity.volume, identity.file)
            }
            ReleasePhase::Published(identity) if identity.file != 0 => {
                (2, identity.volume, identity.file)
            }
            ReleasePhase::Publishing(identity) if identity.file != 0 => {
                (3, identity.volume, identity.file)
            }
            _ => return Err(Error::InvalidRecord),
        };
        body.push(tag);
        body.extend_from_slice(&volume.to_le_bytes());
        body.extend_from_slice(&file.to_le_bytes());
        body.extend_from_slice(&receipt.files.to_le_bytes());
        body.extend_from_slice(&receipt.bytes.to_le_bytes());
        seal_payload(key, HEADER, &binding, body)
    }

    fn binding(key: &LedgerKey, scope: CollectionIdentity) -> Result<[u8; 32], Error> {
        if scope.vault != key.vault || scope.collection == [0; 16] || scope.key_id == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&key.vault.0);
        bytes[16..].copy_from_slice(&scope.collection);
        Ok(bytes)
    }
}
