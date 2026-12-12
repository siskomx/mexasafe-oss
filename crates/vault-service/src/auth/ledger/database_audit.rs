//! Sealed audit journal for connector activity, credential changes, and file actions.

#[cfg(any(windows, test))]
mod activity;
mod archive;
pub use archive::AuditArchive;
pub(crate) use archive::{MAX_MANAGED_BATCH_BYTES, inspect_managed_audit_batch};

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use vault_core::policy::PrincipalId;
use vault_protocol::SessionId;
#[cfg(any(windows, test))]
use vault_protocol::broker::restore::State as ChangeState;
use zeroize::Zeroizing;

use crate::{
    coordinator::{DatabaseAccess, DocumentTarget},
    sessions::ExecutionIdentity,
};

#[cfg(windows)]
use super::change_receipts::CommitEvidence;
#[cfg(any(windows, test))]
use super::change_receipts::{Binding as ChangeReceipt, Kind as ChangeKind};
use super::{
    Error, Ledger, LedgerKey,
    record::{MAX_SEALED_RECORD, SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
};
#[cfg(windows)]
use vault_core::storage::sqlite::CommitFingerprint;

pub(super) const SCHEMA: &str = "
    CREATE TABLE database_audit (
        sequence INTEGER PRIMARY KEY CHECK(sequence>0), body BLOB NOT NULL
    ) STRICT;
    CREATE TABLE database_audit_head (
        id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL
    ) STRICT;
";
const ENTRY: [u8; 8] = *b"MXDAUD\x01\0";
const HEAD: [u8; 8] = *b"MXDATH\x01\0";
const MAX_ENTRIES: i64 = 65_536;
const OUTCOME_RESERVE: i64 = 256;
const CREDENTIAL_RESERVE: i64 = 64;
const ENROLLED: u8 = 6;
const REPLACED: u8 = 7;
const REVOKED: u8 = 8;
const RECOVERY_LOCKED: u8 = 9;
const EXPORT_ADMITTED: u8 = 10;
const RESTORE_ADMITTED: u8 = 14;
const RESTORE_BASE: u8 = 15;
const RESTORE_COMMITTED: u8 = 16;
const RESTORE_FAILED: u8 = 17;
const RESTORE_UNCONFIRMED: u8 = 18;
const RESTORE_VERSION: u8 = 19;
const DELETE_ADMITTED: u8 = 20;
const DELETE_COMMITTED: u8 = 21;
const DELETE_FAILED: u8 = 22;
const DELETE_UNCONFIRMED: u8 = 23;
const RESTORE_DELETED_ADMITTED: u8 = 24;
const RESTORE_REMOVED: u8 = 25;
const HOSTED_SHARE_REVOKED: u8 = 26;
const HOSTED_SHARE_REINSTATED: u8 = 27;
const SESSION_STARTED: u8 = 28;
const KEY_REMOVED: u8 = 29;
const BACKUP_VERIFIED: u8 = 30;
const RESTORED_VAULT_VERIFIED: u8 = 31;
const SHARED_VIEW_DELIVERED: u8 = 32;
const SHARED_EDIT_DELIVERED: u8 = 33;
const SHARED_SAVE_COMMITTED: u8 = 34;
const SHARED_SAVE_UNCONFIRMED: u8 = 35;
const RETENTION_ADMITTED: u8 = 36;
const RETENTION_COMMITTED: u8 = 37;
const RETENTION_FAILED: u8 = 38;
const RETENTION_UNCONFIRMED: u8 = 39;
const PURGE_ADMITTED: u8 = 40;
const PURGE_COMMITTED: u8 = 41;
const PURGE_FAILED: u8 = 42;
const PURGE_UNCONFIRMED: u8 = 43;
const COLLECTION_RESTORE_ADMITTED: u8 = 44;
const COLLECTION_RESTORE_COMMITTED: u8 = 45;
const COLLECTION_RESTORE_FAILED: u8 = 46;
const COLLECTION_RESTORE_UNCONFIRMED: u8 = 47;
const PROTECTED_SHARE_OFFERED: u8 = 48;

#[cfg(any(windows, test))]
pub(crate) enum HistoryAuditAction {
    ChangeRetention {
        revision: u64,
        minimum: Option<std::num::NonZeroU64>,
    },
    Purge {
        oldest: u64,
        retain_from: u64,
    },
    RestoreCollection {
        current: u64,
        retained: u64,
    },
}

#[cfg(any(windows, test))]
pub(crate) struct HistoryAdmission {
    vault: vault_protocol::VaultId,
    identifiers: [[u8; 16]; 3],
    sequence: i64,
    admission_tag: u8,
}

#[cfg(any(windows, test))]
pub(crate) enum HistoryOutcome {
    Committed,
    Failed,
    Unconfirmed,
}

#[cfg(any(windows, test))]
impl Ledger {
    pub(crate) fn record_history_admission(
        &self,
        session: SessionId,
        collection: vault_core::storage::envelope::CollectionIdentity,
        principal: PrincipalId,
        action: HistoryAuditAction,
    ) -> Result<HistoryAdmission, Error> {
        let (tag, first, second) = match action {
            HistoryAuditAction::ChangeRetention { revision, minimum } => (
                RETENTION_ADMITTED,
                revision,
                minimum.map_or(0, std::num::NonZeroU64::get),
            ),
            HistoryAuditAction::Purge {
                oldest,
                retain_from,
            } => (PURGE_ADMITTED, oldest, retain_from),
            HistoryAuditAction::RestoreCollection { current, retained } => {
                (COLLECTION_RESTORE_ADMITTED, current, retained)
            }
        };
        if collection.vault != self.key.vault
            || [session.0, collection.collection, principal.0].contains(&[0; 16])
            || !valid_history_admission(tag, first, second)
        {
            return Err(Error::InvalidRecord);
        }
        let mut detail = [0; 16];
        detail[..8].copy_from_slice(&first.to_le_bytes());
        detail[8..].copy_from_slice(&second.to_le_bytes());
        let identifiers = [session.0, collection.collection, principal.0];
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let sequence = append_event(
            &tx,
            &self.key,
            [identifiers[0], identifiers[1], identifiers[2], detail],
            tag,
            None,
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(HistoryAdmission {
            vault: collection.vault,
            identifiers,
            sequence,
            admission_tag: tag,
        })
    }

    pub(crate) fn record_history_outcome(
        &self,
        admission: HistoryAdmission,
        outcome: HistoryOutcome,
    ) -> Result<(), Error> {
        if admission.vault != self.key.vault {
            return Err(Error::InvalidRecord);
        }
        let [session, collection, principal] = admission.identifiers;
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&admission.sequence.to_le_bytes());
        let tag = match (admission.admission_tag, outcome) {
            (RETENTION_ADMITTED, HistoryOutcome::Committed) => RETENTION_COMMITTED,
            (RETENTION_ADMITTED, HistoryOutcome::Failed) => RETENTION_FAILED,
            (RETENTION_ADMITTED, HistoryOutcome::Unconfirmed) => RETENTION_UNCONFIRMED,
            (PURGE_ADMITTED, HistoryOutcome::Committed) => PURGE_COMMITTED,
            (PURGE_ADMITTED, HistoryOutcome::Failed) => PURGE_FAILED,
            (PURGE_ADMITTED, HistoryOutcome::Unconfirmed) => PURGE_UNCONFIRMED,
            (COLLECTION_RESTORE_ADMITTED, HistoryOutcome::Committed) => {
                COLLECTION_RESTORE_COMMITTED
            }
            (COLLECTION_RESTORE_ADMITTED, HistoryOutcome::Failed) => COLLECTION_RESTORE_FAILED,
            (COLLECTION_RESTORE_ADMITTED, HistoryOutcome::Unconfirmed) => {
                COLLECTION_RESTORE_UNCONFIRMED
            }
            _ => return Err(Error::InvalidRecord),
        };
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        append_event(
            &tx,
            &self.key,
            [session, collection, principal, reference],
            tag,
            Some(admission.sequence),
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }
}

fn valid_history_admission(tag: u8, first: u64, second: u64) -> bool {
    first > 0
        && second <= i64::MAX as u64
        && match tag {
            PURGE_ADMITTED => second > first,
            COLLECTION_RESTORE_ADMITTED => second > 0 && second < first && first < i64::MAX as u64,
            _ => true,
        }
}

const EVENT_BYTES: usize = 4 * 16 + 8 + 1;
const SEALED_EVENT_BYTES: usize = SEALED_RECORD_OVERHEAD + EVENT_BYTES;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditCheckpoint {
    pub sequence: i64,
    pub digest: [u8; 32],
}

pub(crate) struct DatabaseAdmission {
    target: DocumentTarget,
    caller: ExecutionIdentity,
    write_sequence: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DatabaseWriteOutcome {
    Committed = 3,
    Rejected = 4,
    Unconfirmed = 5,
}

#[cfg(any(windows, test))]
pub(crate) struct ExportAdmission {
    target: DocumentTarget,
    principal: PrincipalId,
    sequence: i64,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
pub(crate) enum ExportOutcome {
    Published = 11,
    Failed = 12,
    Unconfirmed = 13,
}

#[cfg(any(windows, test))]
pub(crate) struct RestoreAdmission {
    target: DocumentTarget,
    principal: PrincipalId,
    sequence: i64,
    receipt: Option<ChangeReceipt>,
}

#[cfg(any(windows, test))]
pub(crate) enum RestoreOutcome {
    Committed(vault_protocol::VersionId),
    Failed,
    Unconfirmed,
}

#[cfg(any(windows, test))]
pub(crate) struct DeleteAdmission {
    target: DocumentTarget,
    principal: PrincipalId,
    sequence: i64,
    receipt: Option<ChangeReceipt>,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum DeleteOutcome {
    Committed = DELETE_COMMITTED,
    Failed = DELETE_FAILED,
    Unconfirmed = DELETE_UNCONFIRMED,
}

#[derive(Clone, Copy, Default)]
struct Journal {
    base: AuditCheckpoint,
    head: AuditCheckpoint,
    pending: Option<Pending>,
}

#[derive(Clone, Copy)]
struct Pending {
    through: AuditCheckpoint,
    receiver: [u8; 32],
}

impl Ledger {
    #[cfg(any(windows, test))]
    pub(crate) fn record_backup_verification(
        &self,
        principal: PrincipalId,
        checkpoint: super::vault_backup::Checkpoint,
    ) -> Result<(), Error> {
        let fields = checkpoint_audit_fields(principal, checkpoint)?;
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        append_event(&tx, &self.key, fields, BACKUP_VERIFIED, None)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_restored_vault_verification(
        &self,
        principal: PrincipalId,
        review: &super::vault_backup::RestoreReview,
    ) -> Result<(), Error> {
        let fields = checkpoint_audit_fields(principal, review.checkpoint())?;
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let mut state = Self::restore_state(&tx, &self.key)?.ok_or(Error::Authentication)?;
        if state.stamp != review.stamp(self.key.vault) {
            return Err(Error::Authentication);
        }
        if state.activation_recorded {
            return Ok(());
        }
        append_event(&tx, &self.key, fields, RESTORED_VAULT_VERIFIED, None)?;
        state.activation_recorded = true;
        state.store(&tx, &self.key)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_session_lifecycle(
        &self,
        event: &crate::lifecycle_audit::Event,
    ) -> Result<(), Error> {
        use crate::lifecycle_audit::Kind;

        if event.vault != self.key.vault || [event.session.0, event.principal.0].contains(&[0; 16])
        {
            return Err(Error::InvalidRecord);
        }
        let (tag, resource, version) = match event.kind {
            Kind::SessionStarted => (SESSION_STARTED, [0; 16], [0; 16]),
            Kind::KeyRemoved => (KEY_REMOVED, [0; 16], [0; 16]),
            Kind::SharedSnapshot {
                resource,
                version,
                mode,
            } => (
                match mode {
                    vault_protocol::broker::Mode::View => SHARED_VIEW_DELIVERED,
                    vault_protocol::broker::Mode::Edit => SHARED_EDIT_DELIVERED,
                },
                resource.0,
                version.0,
            ),
            Kind::SharedSave {
                resource,
                version,
                confirmed,
            } => (
                if confirmed {
                    SHARED_SAVE_COMMITTED
                } else {
                    SHARED_SAVE_UNCONFIRMED
                },
                resource.0,
                version.0,
            ),
        };
        if matches!(
            tag,
            SHARED_VIEW_DELIVERED
                | SHARED_EDIT_DELIVERED
                | SHARED_SAVE_COMMITTED
                | SHARED_SAVE_UNCONFIRMED
        ) && [resource, version].contains(&[0; 16])
        {
            return Err(Error::InvalidRecord);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        append_event_at(
            &tx,
            &self.key,
            [event.session.0, resource, event.principal.0, version],
            tag,
            None,
            event.unix_seconds,
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    #[cfg(windows)]
    pub(crate) fn prepare_restore_commit(
        &self,
        admission: &RestoreAdmission,
        fingerprint: CommitFingerprint,
        version: vault_protocol::VersionId,
    ) -> Result<(), Error> {
        self.bind_change_commit(
            admission.receipt.ok_or(Error::InvalidRecord)?,
            CommitEvidence {
                fingerprint,
                version,
                session: admission.target.session,
                audit_admission: admission.sequence,
            },
        )
    }

    #[cfg(windows)]
    pub(crate) fn prepare_delete_commit(
        &self,
        admission: &DeleteAdmission,
        fingerprint: CommitFingerprint,
        version: vault_protocol::VersionId,
    ) -> Result<(), Error> {
        self.bind_change_commit(
            admission.receipt.ok_or(Error::InvalidRecord)?,
            CommitEvidence {
                fingerprint,
                version,
                session: admission.target.session,
                audit_admission: admission.sequence,
            },
        )
    }

    /// The installed broker checks the exact sealed collection record before reconciliation.
    #[cfg(windows)]
    pub(crate) fn reconcile_change_commit(
        &self,
        binding: ChangeReceipt,
        proof: CommitEvidence,
    ) -> Result<(), Error> {
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if !self.confirm_change_receipt(&tx, binding, proof)? {
            return Ok(());
        }
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&proof.audit_admission.to_le_bytes());
        let deletion = binding.kind == ChangeKind::Delete;
        append_event(
            &tx,
            &self.key,
            [
                proof.session.0,
                binding.resource.0,
                binding.owner.principal.0,
                reference,
            ],
            if deletion {
                DELETE_COMMITTED
            } else {
                RESTORE_COMMITTED
            },
            Some(proof.audit_admission),
        )?;
        if !deletion {
            append_event(
                &tx,
                &self.key,
                [
                    proof.session.0,
                    binding.resource.0,
                    binding.owner.principal.0,
                    proof.version.0,
                ],
                RESTORE_VERSION,
                None,
            )?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    #[cfg(any(windows, test))]
    pub(super) fn audit_hosted_share_revocation(
        &self,
        session: SessionId,
        scope: crate::coordinator::ShareScope,
    ) {
        let result = (|| {
            let tx = rusqlite::Transaction::new_unchecked(
                &self.connection,
                TransactionBehavior::Immediate,
            )?;
            record_hosted_share_change(&tx, &self.key, session, scope, true)?;
            tx.commit().map_err(Error::DurabilityUnknown)
        })();
        if result.is_err() {
            #[cfg(windows)]
            crate::host::publish_audit_notice(
                self.key.vault,
                crate::audit_health::Notice::HostedRevocationMissing,
            );
        }
    }

    // Access is already locked. The audit channel can fail independently
    // without delaying or reverting the credential state transition.
    pub(super) fn audit_credential_lock(
        &self,
        credential: [u8; 16],
        affected: PrincipalId,
        recovery: Option<(SessionId, PrincipalId)>,
    ) {
        let result = (|| {
            let (tag, fields) = match recovery {
                Some((session, operator)) => (
                    RECOVERY_LOCKED,
                    [session.0, credential, operator.0, affected.0],
                ),
                None => (REVOKED, [[0; 16], credential, affected.0, [0; 16]]),
            };
            let tx = rusqlite::Transaction::new_unchecked(
                &self.connection,
                TransactionBehavior::Immediate,
            )?;
            append_event(&tx, &self.key, fields, tag, None)?;
            tx.commit().map_err(Error::DurabilityUnknown)
        })();
        if result.is_err() {
            #[cfg(windows)]
            crate::host::publish_audit_notice(
                self.key.vault,
                crate::audit_health::Notice::CredentialLockMissing,
            );
        }
    }

    pub(crate) fn record_database_admission(
        &self,
        target: DocumentTarget,
        caller: ExecutionIdentity,
        access: DatabaseAccess,
    ) -> Result<DatabaseAdmission, Error> {
        let tag = match access {
            DatabaseAccess::Read => 1,
            DatabaseAccess::Write
            | DatabaseAccess::Create
            | DatabaseAccess::Update
            | DatabaseAccess::Delete
            | DatabaseAccess::Backup
            | DatabaseAccess::Restore => 2,
        };
        let sequence =
            self.append_resource_event(target, caller.principal.0, caller.profile.0, tag, None)?;
        Ok(DatabaseAdmission {
            target,
            caller,
            write_sequence: (tag == 2).then_some(sequence),
        })
    }

    pub(crate) fn record_database_outcome(
        &self,
        admission: DatabaseAdmission,
        outcome: DatabaseWriteOutcome,
    ) -> Result<(), Error> {
        let sequence = admission.write_sequence.ok_or(Error::InvalidRecord)?;
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&sequence.to_le_bytes());
        self.append_resource_event(
            admission.target,
            admission.caller.principal.0,
            reference,
            outcome as u8,
            Some(sequence),
        )?;
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_export_admission(
        &self,
        target: DocumentTarget,
        principal: PrincipalId,
        version: vault_protocol::VersionId,
    ) -> Result<ExportAdmission, Error> {
        if [target.session.0, principal.0, version.0].contains(&[0; 16]) {
            return Err(Error::InvalidRecord);
        }
        let sequence =
            self.append_resource_event(target, principal.0, version.0, EXPORT_ADMITTED, None)?;
        Ok(ExportAdmission {
            target,
            principal,
            sequence,
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_export_outcome(
        &self,
        admission: ExportAdmission,
        outcome: ExportOutcome,
    ) -> Result<(), Error> {
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&admission.sequence.to_le_bytes());
        self.append_resource_event(
            admission.target,
            admission.principal.0,
            reference,
            outcome as u8,
            Some(admission.sequence),
        )?;
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_restore_admission(
        &self,
        target: DocumentTarget,
        principal: PrincipalId,
        scope: crate::coordinator::RestoreScope,
        receipt: Option<ChangeReceipt>,
    ) -> Result<RestoreAdmission, Error> {
        if target.vault != self.key.vault
            || scope.vault != target.vault
            || scope.resource != target.resource
        {
            return Err(Error::WrongVault);
        }
        if scope.retained == scope.current {
            return Err(Error::InvalidRecord);
        }
        self.record_restore_versions(
            target,
            principal,
            scope.retained,
            scope.current,
            [RESTORE_ADMITTED, RESTORE_BASE],
            receipt,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_deleted_restore_admission(
        &self,
        target: DocumentTarget,
        principal: PrincipalId,
        scope: crate::coordinator::DeletedRestoreScope,
        receipt: Option<ChangeReceipt>,
    ) -> Result<RestoreAdmission, Error> {
        if target.vault != self.key.vault
            || scope.vault != target.vault
            || scope.resource != target.resource
        {
            return Err(Error::WrongVault);
        }
        self.record_restore_versions(
            target,
            principal,
            scope.retained,
            scope.removed,
            [RESTORE_DELETED_ADMITTED, RESTORE_REMOVED],
            receipt,
        )
    }

    #[cfg(any(windows, test))]
    fn record_restore_versions(
        &self,
        target: DocumentTarget,
        principal: PrincipalId,
        retained: vault_protocol::VersionId,
        base: vault_protocol::VersionId,
        [admitted, base_tag]: [u8; 2],
        receipt: Option<ChangeReceipt>,
    ) -> Result<RestoreAdmission, Error> {
        if [
            target.session.0,
            target.resource.0,
            principal.0,
            retained.0,
            base.0,
        ]
        .contains(&[0; 16])
        {
            return Err(Error::InvalidRecord);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if let Some(receipt) = receipt {
            let kind = if admitted == RESTORE_ADMITTED {
                ChangeKind::Restore
            } else {
                ChangeKind::RestoreDeleted
            };
            require_receipt_scope(receipt, target, principal, kind, base, Some(retained))?;
            self.insert_change_receipt(&tx, receipt)?;
        }
        let sequence = append_event(
            &tx,
            &self.key,
            [target.session.0, target.resource.0, principal.0, retained.0],
            admitted,
            None,
        )?;
        append_event(
            &tx,
            &self.key,
            [target.session.0, target.resource.0, principal.0, base.0],
            base_tag,
            None,
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(RestoreAdmission {
            target,
            principal,
            sequence,
            receipt,
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_delete_admission(
        &self,
        target: DocumentTarget,
        principal: PrincipalId,
        scope: crate::coordinator::DeleteScope,
        receipt: Option<ChangeReceipt>,
    ) -> Result<DeleteAdmission, Error> {
        if target.vault != self.key.vault
            || scope.vault != target.vault
            || scope.resource != target.resource
        {
            return Err(Error::WrongVault);
        }
        let fields = [
            target.session.0,
            target.resource.0,
            principal.0,
            scope.current.0,
        ];
        if fields.contains(&[0; 16]) {
            return Err(Error::InvalidRecord);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if let Some(receipt) = receipt {
            require_receipt_scope(
                receipt,
                target,
                principal,
                ChangeKind::Delete,
                scope.current,
                None,
            )?;
            self.insert_change_receipt(&tx, receipt)?;
        }
        let sequence = append_event(&tx, &self.key, fields, DELETE_ADMITTED, None)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(DeleteAdmission {
            target,
            principal,
            sequence,
            receipt,
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_delete_outcome(
        &self,
        admission: DeleteAdmission,
        outcome: DeleteOutcome,
    ) -> Result<(), Error> {
        let target = admission.target;
        if target.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&admission.sequence.to_le_bytes());
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        append_event(
            &tx,
            &self.key,
            [
                target.session.0,
                target.resource.0,
                admission.principal.0,
                reference,
            ],
            outcome as u8,
            Some(admission.sequence),
        )?;
        if let Some(receipt) = admission.receipt {
            let state = match outcome {
                DeleteOutcome::Committed => ChangeState::Committed(receipt.base),
                DeleteOutcome::Failed => ChangeState::Failed,
                DeleteOutcome::Unconfirmed => ChangeState::Unconfirmed,
            };
            self.update_change_receipt(&tx, receipt, state)?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn record_restore_outcome(
        &self,
        admission: RestoreAdmission,
        outcome: RestoreOutcome,
    ) -> Result<(), Error> {
        let mut reference = [0; 16];
        reference[..8].copy_from_slice(&admission.sequence.to_le_bytes());
        let target = admission.target;
        if target.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let (tag, version, state) = match outcome {
            RestoreOutcome::Committed(version) if version.0 != [0; 16] => (
                RESTORE_COMMITTED,
                Some(version),
                ChangeState::Committed(version),
            ),
            RestoreOutcome::Committed(_) => return Err(Error::InvalidRecord),
            RestoreOutcome::Failed => (RESTORE_FAILED, None, ChangeState::Failed),
            RestoreOutcome::Unconfirmed => (RESTORE_UNCONFIRMED, None, ChangeState::Unconfirmed),
        };
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        append_event(
            &tx,
            &self.key,
            [
                target.session.0,
                target.resource.0,
                admission.principal.0,
                reference,
            ],
            tag,
            Some(admission.sequence),
        )?;
        if let Some(version) = version {
            append_event(
                &tx,
                &self.key,
                [
                    target.session.0,
                    target.resource.0,
                    admission.principal.0,
                    version.0,
                ],
                RESTORE_VERSION,
                None,
            )?;
        }
        if let Some(receipt) = admission.receipt {
            self.update_change_receipt(&tx, receipt, state)?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    fn append_resource_event(
        &self,
        target: DocumentTarget,
        principal: [u8; 16],
        detail: [u8; 16],
        tag: u8,
        admission: Option<i64>,
    ) -> Result<i64, Error> {
        if target.vault != self.key.vault || target.resource.0 == [0; 16] {
            return Err(Error::WrongVault);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let sequence = append_event(
            &tx,
            &self.key,
            [target.session.0, target.resource.0, principal, detail],
            tag,
            admission,
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(sequence)
    }

    /// Authenticate the full retained journal and its committed tail.
    pub fn verify_database_audit(&self) -> Result<AuditCheckpoint, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let journal = read_head(&tx, &self.key)?;
        walk_retained(&tx, &self.key, &journal, |_, _| Ok(()))?;
        tx.commit()?;
        Ok(journal.head)
    }

    #[cfg(test)]
    pub(crate) fn database_outcomes(&self) -> Result<Vec<(i64, DatabaseWriteOutcome)>, Error> {
        Ok(self
            .test_audit_payloads()?
            .into_iter()
            .filter_map(|payload| {
                let outcome = match payload[EVENT_BYTES - 1] {
                    3 => DatabaseWriteOutcome::Committed,
                    4 => DatabaseWriteOutcome::Rejected,
                    5 => DatabaseWriteOutcome::Unconfirmed,
                    _ => return None,
                };
                let admission = i64::from_le_bytes(payload[48..56].try_into().unwrap());
                Some((admission, outcome))
            })
            .collect())
    }

    #[cfg(test)]
    pub(super) fn test_audit_payloads(&self) -> Result<Vec<[u8; EVENT_BYTES]>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let journal = read_head(&tx, &self.key)?;
        let mut previous = journal.base;
        let mut entries = Vec::new();
        walk_retained(&tx, &self.key, &journal, |checkpoint, body| {
            let payload = open_payload(
                &self.key,
                ENTRY,
                &context(&self.key, checkpoint.sequence, previous.digest),
                body,
            )?;
            entries.push(payload.as_slice().try_into().unwrap());
            previous = checkpoint;
            Ok(())
        })?;
        tx.commit()?;
        Ok(entries)
    }
}

pub(super) fn record_credential_change(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    session: SessionId,
    operator: PrincipalId,
    credential: [u8; 16],
    replaced: Option<[u8; 16]>,
) -> Result<(), Error> {
    append_event(
        tx,
        key,
        [
            session.0,
            credential,
            operator.0,
            replaced.unwrap_or_default(),
        ],
        if replaced.is_some() {
            REPLACED
        } else {
            ENROLLED
        },
        None,
    )?;
    Ok(())
}

#[cfg(any(windows, test))]
pub(super) fn record_hosted_share_change(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    session: SessionId,
    scope: crate::coordinator::ShareScope,
    revoked: bool,
) -> Result<(), Error> {
    let event = if revoked {
        HOSTED_SHARE_REVOKED
    } else {
        HOSTED_SHARE_REINSTATED
    };
    record_hosted_share_event(tx, key, session, scope, event)
}

#[cfg(windows)]
pub(super) fn record_protected_share_offer(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    session: SessionId,
    scope: crate::coordinator::ShareScope,
) -> Result<(), Error> {
    record_hosted_share_event(tx, key, session, scope, PROTECTED_SHARE_OFFERED)
}

#[cfg(any(windows, test))]
fn record_hosted_share_event(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    session: SessionId,
    scope: crate::coordinator::ShareScope,
    event: u8,
) -> Result<(), Error> {
    append_event(
        tx,
        key,
        [
            session.0,
            scope.resource.0,
            scope.owner.principal.0,
            scope.recipient.principal.0,
        ],
        event,
        None,
    )?;
    Ok(())
}

#[cfg(any(windows, test))]
fn require_receipt_scope(
    receipt: ChangeReceipt,
    target: DocumentTarget,
    principal: PrincipalId,
    kind: ChangeKind,
    base: vault_protocol::VersionId,
    retained: Option<vault_protocol::VersionId>,
) -> Result<(), Error> {
    if receipt.vault != target.vault
        || receipt.resource != target.resource
        || receipt.owner.principal != principal
        || receipt.kind != kind
        || receipt.base != base
        || receipt.retained != retained
    {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn checkpoint_audit_fields(
    principal: PrincipalId,
    checkpoint: super::vault_backup::Checkpoint,
) -> Result<[[u8; 16]; 4], Error> {
    if principal.0 == [0; 16] || checkpoint.0 == [0; 32] {
        return Err(Error::InvalidRecord);
    }
    let (first, second) = checkpoint.0.split_at(16);
    Ok([
        first.try_into().unwrap(),
        second.try_into().unwrap(),
        principal.0,
        [0; 16],
    ])
}

fn append_event(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    fields: [[u8; 16]; 4],
    tag: u8,
    admission: Option<i64>,
) -> Result<i64, Error> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidRecord)?
        .as_secs();
    append_event_at(tx, key, fields, tag, admission, unix_seconds)
}

fn append_event_at(
    tx: &rusqlite::Transaction<'_>,
    key: &LedgerKey,
    fields: [[u8; 16]; 4],
    tag: u8,
    admission: Option<i64>,
    unix_seconds: u64,
) -> Result<i64, Error> {
    let journal = read_head(tx, key)?;
    let head = journal.head;
    let last: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT sequence,substr(body,1,?1) FROM database_audit ORDER BY sequence DESC LIMIT 1",
            [MAX_SEALED_RECORD as i64 + 1],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match last {
        None if head == journal.base => {}
        Some((sequence, body))
            if sequence == head.sequence && Sha256::digest(&body)[..] == head.digest => {}
        _ => return Err(Error::Authentication),
    }
    let capacity = match tag {
        1
        | 2
        | EXPORT_ADMITTED
        | RETENTION_ADMITTED
        | PURGE_ADMITTED
        | COLLECTION_RESTORE_ADMITTED
        | RESTORE_ADMITTED
        | RESTORE_BASE
        | DELETE_ADMITTED
        | RESTORE_DELETED_ADMITTED
        | RESTORE_REMOVED
        | HOSTED_SHARE_REINSTATED
        | PROTECTED_SHARE_OFFERED
        | SESSION_STARTED
        | KEY_REMOVED
        | BACKUP_VERIFIED
        | RESTORED_VAULT_VERIFIED
        | SHARED_VIEW_DELIVERED
        | SHARED_EDIT_DELIVERED => MAX_ENTRIES - OUTCOME_RESERVE - CREDENTIAL_RESERVE,
        3..=5
        | 11..=13
        | RESTORE_COMMITTED
        | RESTORE_FAILED
        | RESTORE_UNCONFIRMED
        | DELETE_COMMITTED
        | DELETE_FAILED
        | DELETE_UNCONFIRMED
        | RESTORE_VERSION
        | SHARED_SAVE_COMMITTED
        | SHARED_SAVE_UNCONFIRMED
        | RETENTION_COMMITTED
        | RETENTION_FAILED
        | RETENTION_UNCONFIRMED
        | PURGE_COMMITTED
        | PURGE_FAILED
        | PURGE_UNCONFIRMED
        | COLLECTION_RESTORE_COMMITTED
        | COLLECTION_RESTORE_FAILED
        | COLLECTION_RESTORE_UNCONFIRMED => MAX_ENTRIES - CREDENTIAL_RESERVE,
        _ => MAX_ENTRIES,
    };
    if head.sequence - journal.base.sequence >= capacity {
        return Err(Error::AuditCapacity);
    }
    if admission.is_some_and(|sequence| sequence <= 0 || sequence > head.sequence) {
        return Err(Error::InvalidRecord);
    }
    let sequence = head.sequence.checked_add(1).ok_or(Error::AuditCapacity)?;
    let mut payload = Zeroizing::new(Vec::with_capacity(EVENT_BYTES));
    payload.extend(fields.into_iter().flatten());
    payload.extend(unix_seconds.to_le_bytes());
    payload.push(tag);
    let body = seal_payload(key, ENTRY, &context(key, sequence, head.digest), payload)?;
    let next = AuditCheckpoint {
        sequence,
        digest: Sha256::digest(&body).into(),
    };
    tx.execute(
        "INSERT INTO database_audit VALUES(?1,?2)",
        params![sequence, body],
    )?;
    store_head(
        tx,
        key,
        Journal {
            head: next,
            ..journal
        },
    )?;
    Ok(sequence)
}

fn walk_retained(
    connection: &Connection,
    key: &LedgerKey,
    journal: &Journal,
    mut visit: impl FnMut(AuditCheckpoint, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut matched = journal.pending.is_none();
    walk_records(
        connection,
        key,
        journal.base,
        journal.head,
        i64::MAX,
        |checkpoint, body| {
            matched |= journal
                .pending
                .is_some_and(|pending| pending.through == checkpoint);
            visit(checkpoint, body)
        },
    )?;
    if !matched {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn walk_records(
    connection: &Connection,
    key: &LedgerKey,
    base: AuditCheckpoint,
    through: AuditCheckpoint,
    upper_bound: i64,
    mut visit: impl FnMut(AuditCheckpoint, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut actual = base;
    let mut query = connection.prepare(
        "SELECT sequence,substr(body,1,?1) FROM database_audit
         WHERE sequence <= ?2 ORDER BY sequence LIMIT ?3",
    )?;
    let mut rows = query.query(params![
        MAX_SEALED_RECORD as i64 + 1,
        upper_bound,
        MAX_ENTRIES + 1
    ])?;
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        if Some(sequence) != actual.sequence.checked_add(1) || sequence > through.sequence {
            return Err(Error::Authentication);
        }
        let body: Vec<u8> = row.get(1)?;
        actual = verify_entry(key, actual, sequence, &body)?;
        visit(actual, &body)?;
    }
    if actual != through {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn verify_entry(
    key: &LedgerKey,
    previous: AuditCheckpoint,
    sequence: i64,
    body: &[u8],
) -> Result<AuditCheckpoint, Error> {
    read_event(key, previous, sequence, body)?;
    Ok(AuditCheckpoint {
        sequence,
        digest: Sha256::digest(body).into(),
    })
}

fn read_event(
    key: &LedgerKey,
    previous: AuditCheckpoint,
    sequence: i64,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let payload = open_payload(key, ENTRY, &context(key, sequence, previous.digest), body)?;
    if payload.len() != EVENT_BYTES {
        return Err(Error::InvalidRecord);
    }
    match payload[EVENT_BYTES - 1] {
        1 | 2 => (),
        3..=5
        | 11..=13
        | RESTORE_COMMITTED
        | RESTORE_FAILED
        | RESTORE_UNCONFIRMED
        | DELETE_COMMITTED
        | DELETE_FAILED
        | DELETE_UNCONFIRMED
        | RETENTION_COMMITTED
        | RETENTION_FAILED
        | RETENTION_UNCONFIRMED
        | PURGE_COMMITTED
        | PURGE_FAILED
        | PURGE_UNCONFIRMED
        | COLLECTION_RESTORE_COMMITTED
        | COLLECTION_RESTORE_FAILED
        | COLLECTION_RESTORE_UNCONFIRMED => {
            let reference = i64::from_le_bytes(payload[48..56].try_into().unwrap());
            if reference <= 0 || reference >= sequence || payload[56..64] != [0; 8] {
                return Err(Error::InvalidRecord);
            }
        }
        tag @ (RETENTION_ADMITTED | PURGE_ADMITTED | COLLECTION_RESTORE_ADMITTED)
            if payload[..48].chunks_exact(16).all(|field| field != [0; 16])
                && valid_history_admission(
                    tag,
                    u64::from_le_bytes(payload[48..56].try_into().unwrap()),
                    u64::from_le_bytes(payload[56..64].try_into().unwrap()),
                ) => {}
        ENROLLED if payload[48..64] == [0; 16] => (),
        REPLACED if payload[48..64] != [0; 16] && payload[16..32] != payload[48..64] => (),
        REVOKED if payload[..16] == [0; 16] && payload[48..64] == [0; 16] => (),
        RECOVERY_LOCKED if payload[..16] != [0; 16] => (),
        SESSION_STARTED | KEY_REMOVED
            if payload[..16] != [0; 16]
                && payload[16..32] == [0; 16]
                && payload[32..48] != [0; 16]
                && payload[48..64] == [0; 16] => {}

        BACKUP_VERIFIED | RESTORED_VAULT_VERIFIED
            if payload[..32] != [0; 32]
                && payload[32..48] != [0; 16]
                && payload[48..64] == [0; 16] => {}

        EXPORT_ADMITTED
        | RESTORE_ADMITTED
        | RESTORE_BASE
        | RESTORE_VERSION
        | DELETE_ADMITTED
        | RESTORE_DELETED_ADMITTED
        | RESTORE_REMOVED
        | HOSTED_SHARE_REVOKED
        | HOSTED_SHARE_REINSTATED
        | PROTECTED_SHARE_OFFERED
        | SHARED_VIEW_DELIVERED
        | SHARED_EDIT_DELIVERED
        | SHARED_SAVE_COMMITTED
        | SHARED_SAVE_UNCONFIRMED
            if payload[..64].chunks_exact(16).all(|field| field != [0; 16]) => {}
        _ => return Err(Error::InvalidRecord),
    }
    Ok(payload)
}

fn read_head(connection: &Connection, key: &LedgerKey) -> Result<Journal, Error> {
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?1) FROM database_audit_head WHERE id=1",
            [MAX_SEALED_RECORD as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    let Some(body) = body else {
        return Ok(Journal::default());
    };
    let payload = open_payload(key, HEAD, &key.vault.0, &body)?;
    let (head, rest) = payload
        .split_first_chunk::<40>()
        .ok_or(Error::InvalidRecord)?;
    let head = decode_checkpoint(head);
    let (base, pending) = match rest.len() {
        0 => (AuditCheckpoint::default(), None),
        40 => (decode_checkpoint(rest.try_into().unwrap()), None),
        112 => (
            decode_checkpoint(rest[..40].try_into().unwrap()),
            Some(Pending {
                through: decode_checkpoint(rest[40..80].try_into().unwrap()),
                receiver: rest[80..].try_into().unwrap(),
            }),
        ),
        _ => return Err(Error::InvalidRecord),
    };
    if head.sequence <= 0
        || base.sequence < 0
        || head.sequence < base.sequence
        || head.sequence - base.sequence > MAX_ENTRIES
        || (base.sequence == 0 && base != AuditCheckpoint::default())
        || pending.is_some_and(|pending| {
            pending.through.sequence <= base.sequence || pending.through.sequence > head.sequence
        })
    {
        return Err(Error::InvalidRecord);
    }
    Ok(Journal {
        base,
        head,
        pending,
    })
}

fn store_head(connection: &Connection, key: &LedgerKey, journal: Journal) -> Result<(), Error> {
    let mut payload = Zeroizing::new(encode_checkpoint(journal.head).to_vec());
    if journal.base.sequence != 0 || journal.pending.is_some() {
        payload.extend(encode_checkpoint(journal.base));
    }
    if let Some(pending) = journal.pending {
        payload.extend(encode_checkpoint(pending.through));
        payload.extend(pending.receiver);
    }
    let body = seal_payload(key, HEAD, &key.vault.0, payload)?;
    connection.execute(
        "INSERT INTO database_audit_head VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET body=excluded.body",
        [body],
    )?;
    Ok(())
}

fn encode_checkpoint(checkpoint: AuditCheckpoint) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..8].copy_from_slice(&checkpoint.sequence.to_le_bytes());
    bytes[8..].copy_from_slice(&checkpoint.digest);
    bytes
}

fn decode_checkpoint(bytes: &[u8; 40]) -> AuditCheckpoint {
    AuditCheckpoint {
        sequence: i64::from_le_bytes(bytes[..8].try_into().unwrap()),
        digest: bytes[8..].try_into().unwrap(),
    }
}

fn context(key: &LedgerKey, sequence: i64, previous: [u8; 32]) -> [u8; 56] {
    let mut bytes = [0; 56];
    bytes[..16].copy_from_slice(&key.vault.0);
    bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
    bytes[24..].copy_from_slice(&previous);
    bytes
}
