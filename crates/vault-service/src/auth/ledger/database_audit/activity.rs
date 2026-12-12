//! Summarize recent authenticated records observed by the performing account.

use std::collections::VecDeque;

use vault_protocol::broker::activity::{Entry, Event, Filter, PAGE_LIMIT};

use super::*;

const MAX_SCAN: i64 = 64;

impl Ledger {
    #[cfg(test)]
    pub(crate) fn recent_file_activity(&self, principal: PrincipalId) -> Result<Vec<Entry>, Error> {
        self.file_activity(principal, Filter::Recent)
    }

    pub(crate) fn file_activity(
        &self,
        principal: PrincipalId,
        filter: Filter,
    ) -> Result<Vec<Entry>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let journal = read_head(&tx, &self.key)?;
        let latest = tx.query_row("SELECT MAX(sequence) FROM database_audit", [], |row| {
            row.get::<_, Option<i64>>(0)
        })?;
        if journal.head == journal.base {
            if latest.is_some() {
                return Err(Error::Authentication);
            }
            tx.commit()?;
            return Ok(Vec::new());
        }
        if latest != Some(journal.head.sequence) {
            return Err(Error::Authentication);
        }

        let start = journal.base.sequence.max(journal.head.sequence - MAX_SCAN);
        let mut previous = journal.base;
        if start != previous.sequence {
            let body: Vec<u8> = tx.query_row(
                "SELECT substr(body,1,?1) FROM database_audit WHERE sequence=?2",
                params![SEALED_EVENT_BYTES as i64 + 1, start],
                |row| row.get(0),
            )?;
            if body.len() != SEALED_EVENT_BYTES {
                return Err(Error::InvalidRecord);
            }
            // The next authenticated record commits this predecessor digest.
            previous = AuditCheckpoint {
                sequence: start,
                digest: Sha256::digest(&body).into(),
            };
        }

        let page_limit = match filter {
            Filter::Recent => PAGE_LIMIT,
            Filter::BackupVerification => 1,
        };
        let mut entries = VecDeque::with_capacity(page_limit);
        {
            let mut query = tx.prepare(
                "SELECT sequence,substr(body,1,?1) FROM database_audit
                 WHERE sequence>?2 ORDER BY sequence LIMIT ?3",
            )?;
            let mut rows = query.query(params![SEALED_EVENT_BYTES as i64 + 1, start, MAX_SCAN])?;
            while let Some(row) = rows.next()? {
                let sequence: i64 = row.get(0)?;
                if Some(sequence) != previous.sequence.checked_add(1) {
                    return Err(Error::Authentication);
                }
                let body: Vec<u8> = row.get(1)?;
                let payload = read_event(&self.key, previous, sequence, &body)?;
                previous = AuditCheckpoint {
                    sequence,
                    digest: Sha256::digest(&body).into(),
                };
                if payload[32..48] == principal.0
                    && let Some(event) = file_event(payload[EVENT_BYTES - 1])
                    && (filter == Filter::Recent || event == Event::BackupVerified)
                {
                    let unix_seconds = u64::from_le_bytes(payload[64..72].try_into().unwrap());
                    if entries.len() == page_limit {
                        entries.pop_front();
                    }
                    entries.push_back(Entry {
                        unix_seconds,
                        event,
                    });
                }
            }
        }
        if previous != journal.head {
            return Err(Error::Authentication);
        }
        tx.commit()?;
        Ok(entries.into_iter().rev().collect())
    }
}

fn file_event(tag: u8) -> Option<Event> {
    Some(match tag {
        ENROLLED => Event::KeyEnrolled,
        REPLACED => Event::KeyReplaced,
        REVOKED => Event::KeyRevoked,
        RECOVERY_LOCKED => Event::RecoveryLocked,
        EXPORT_ADMITTED => Event::ExportApproved,
        11 => Event::ExportPublished,
        12 => Event::ExportFailed,
        13 => Event::ExportUnconfirmed,
        RESTORE_COMMITTED => Event::FileRestored,
        RESTORE_FAILED => Event::RestoreFailed,
        RESTORE_UNCONFIRMED => Event::RestoreUnconfirmed,
        DELETE_COMMITTED => Event::FileRemoved,
        DELETE_FAILED => Event::RemoveFailed,
        DELETE_UNCONFIRMED => Event::RemoveUnconfirmed,
        HOSTED_SHARE_REVOKED => Event::SharedAccessRevoked,
        HOSTED_SHARE_REINSTATED => Event::SharedAccessReinstated,
        SESSION_STARTED => Event::SessionStarted,
        KEY_REMOVED => Event::KeyRemoved,
        BACKUP_VERIFIED => Event::BackupVerified,
        RESTORED_VAULT_VERIFIED => Event::RestoredVaultVerified,
        SHARED_VIEW_DELIVERED => Event::SharedViewDelivered,
        SHARED_EDIT_DELIVERED => Event::SharedEditDelivered,
        SHARED_SAVE_COMMITTED => Event::SharedSaveCommitted,
        SHARED_SAVE_UNCONFIRMED => Event::SharedSaveUnconfirmed,
        RETENTION_ADMITTED => Event::RetentionChangeApproved,
        RETENTION_COMMITTED => Event::RetentionChanged,
        RETENTION_FAILED => Event::RetentionChangeFailed,
        RETENTION_UNCONFIRMED => Event::RetentionChangeUnconfirmed,
        PURGE_ADMITTED => Event::HistoryPurgeApproved,
        PURGE_COMMITTED => Event::HistoryPurged,
        PURGE_FAILED => Event::HistoryPurgeFailed,
        PURGE_UNCONFIRMED => Event::HistoryPurgeUnconfirmed,
        COLLECTION_RESTORE_ADMITTED => Event::CollectionRestoreApproved,
        COLLECTION_RESTORE_COMMITTED => Event::CollectionRestored,
        COLLECTION_RESTORE_FAILED => Event::CollectionRestoreFailed,
        COLLECTION_RESTORE_UNCONFIRMED => Event::CollectionRestoreUnconfirmed,
        _ => return None,
    })
}
