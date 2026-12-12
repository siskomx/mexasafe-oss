//! Bounded, account-scoped vault activity.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, Refusal, UNAVAILABLE};

pub(super) const REQUEST: u8 = 226;
const PAGE: u8 = 227;
const DELIVERY_STATUS: u8 = 2;
const DELIVERY: u8 = 254;
const PENDING: u8 = u8::MAX;
const ENTRY_BYTES: usize = 9;
pub const REPLY_BYTES: usize = wire::HEADER + 1 + PAGE_LIMIT * ENTRY_BYTES;

pub const PAGE_LIMIT: usize = 8;
const BACKUP_VERIFICATION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Filter {
    Recent,
    BackupVerification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub unix_seconds: u64,
    pub event: Event,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Event {
    KeyEnrolled,
    KeyReplaced,
    KeyRevoked,
    RecoveryLocked,
    ExportApproved,
    ExportPublished,
    ExportFailed,
    ExportUnconfirmed,
    FileRestored,
    RestoreFailed,
    RestoreUnconfirmed,
    FileRemoved,
    RemoveFailed,
    RemoveUnconfirmed,
    SharedAccessRevoked,
    SharedAccessReinstated,
    SessionStarted,
    KeyRemoved,
    BackupVerified,
    RestoredVaultVerified,
    SharedViewDelivered,
    SharedEditDelivered,
    SharedSaveCommitted,
    SharedSaveUnconfirmed,
    RetentionChangeApproved,
    RetentionChanged,
    RetentionChangeFailed,
    RetentionChangeUnconfirmed,
    HistoryPurgeApproved,
    HistoryPurged,
    HistoryPurgeFailed,
    HistoryPurgeUnconfirmed,
    CollectionRestoreApproved,
    CollectionRestored,
    CollectionRestoreFailed,
    CollectionRestoreUnconfirmed,
}

impl Event {
    fn from_tag(tag: u8) -> Option<Self> {
        use Event::*;
        [
            KeyEnrolled,
            KeyReplaced,
            KeyRevoked,
            RecoveryLocked,
            ExportApproved,
            ExportPublished,
            ExportFailed,
            ExportUnconfirmed,
            FileRestored,
            RestoreFailed,
            RestoreUnconfirmed,
            FileRemoved,
            RemoveFailed,
            RemoveUnconfirmed,
            SharedAccessRevoked,
            SharedAccessReinstated,
            SessionStarted,
            KeyRemoved,
            BackupVerified,
            RestoredVaultVerified,
            SharedViewDelivered,
            SharedEditDelivered,
            SharedSaveCommitted,
            SharedSaveUnconfirmed,
            RetentionChangeApproved,
            RetentionChanged,
            RetentionChangeFailed,
            RetentionChangeUnconfirmed,
            HistoryPurgeApproved,
            HistoryPurged,
            HistoryPurgeFailed,
            HistoryPurgeUnconfirmed,
            CollectionRestoreApproved,
            CollectionRestored,
            CollectionRestoreFailed,
            CollectionRestoreUnconfirmed,
        ]
        .get(usize::from(tag))
        .copied()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    Pending,
    Page(Vec<Entry>),
    Delivery(DeliveryStatus),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DeliveryStatus {
    NotConfigured,
    Unconfirmed,
    Idle,
    Delivered,
    Degraded,
}

pub fn encode_delivery_request(id: RequestId, vault: VaultId) -> Vec<u8> {
    let mut frame = encode_request(id, vault, Filter::Recent);
    frame.push(DELIVERY_STATUS);
    frame
}

pub(super) fn decode_delivery_request(id: RequestId, data: &[u8]) -> Option<VaultId> {
    let (&DELIVERY_STATUS, scope) = data.split_last()? else {
        return None;
    };
    let scope: [u8; 16] = scope.try_into().ok()?;
    (scope != [0; 16] && id.0 != [0; 16]).then_some(VaultId(scope))
}

pub fn encode_request(id: RequestId, vault: VaultId, filter: Filter) -> Vec<u8> {
    let mut frame = wire::header(PROTOCOL_VERSION, id, REQUEST).to_vec();
    frame.extend(vault.0);
    if filter == Filter::BackupVerification {
        frame.push(BACKUP_VERIFICATION);
    }
    frame
}

pub(super) fn decode_request(
    id: RequestId,
    data: &[u8],
) -> Result<(VaultId, Filter), wire::DecodeError> {
    let (scope, filter) = data
        .split_at_checked(16)
        .ok_or(wire::DecodeError::InvalidLength)?;
    let vault: [u8; 16] = scope
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if [id.0, vault].contains(&[0; 16]) {
        return Err(wire::DecodeError::InvalidLength);
    }
    let filter = match filter {
        [] => Filter::Recent,
        [BACKUP_VERIFICATION] => Filter::BackupVerification,
        [_] => return Err(wire::DecodeError::UnknownTag),
        _ => return Err(wire::DecodeError::InvalidLength),
    };
    Ok((VaultId(vault), filter))
}

pub fn encode_reply(id: RequestId, result: Result<Reply, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let tag = match result {
        Ok(Reply::Pending) => {
            frame[wire::HEADER] = PENDING;
            PAGE
        }
        Ok(Reply::Delivery(status)) => {
            frame[wire::HEADER] = DELIVERY;
            frame[wire::HEADER + 1] = status as u8;
            PAGE
        }
        Ok(Reply::Page(entries)) if entries.len() <= PAGE_LIMIT => {
            frame[wire::HEADER] = entries.len() as u8;
            for (entry, bytes) in entries
                .iter()
                .zip(frame[wire::HEADER + 1..].chunks_exact_mut(ENTRY_BYTES))
            {
                bytes[0] = entry.event as u8;
                bytes[1..].copy_from_slice(&entry.unix_seconds.to_le_bytes());
            }
            PAGE
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<Reply, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != REPLY_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, bytes) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    let zeroed = |data: &[u8]| data.iter().all(|&byte| byte == 0);
    match tag {
        DENIED if zeroed(bytes) => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if zeroed(bytes) => Ok(Err(Refusal::Unavailable)),
        PAGE => {
            let (&count, data) = bytes.split_first().ok_or(InvalidLength)?;
            if count == PENDING && zeroed(data) {
                return Ok(Ok(Reply::Pending));
            }
            if count == DELIVERY && zeroed(&data[1..]) {
                use DeliveryStatus::*;
                let status = [NotConfigured, Unconfirmed, Idle, Delivered, Degraded]
                    .get(usize::from(data[0]))
                    .copied()
                    .ok_or(UnknownTag)?;
                return Ok(Ok(Reply::Delivery(status)));
            }
            let used = usize::from(count) * ENTRY_BYTES;
            if used > data.len() || !zeroed(&data[used..]) {
                return Err(InvalidLength);
            }
            let entries = data[..used]
                .chunks_exact(ENTRY_BYTES)
                .map(|bytes| {
                    Ok(Entry {
                        unix_seconds: u64::from_le_bytes(
                            bytes[1..].try_into().map_err(|_| InvalidLength)?,
                        ),
                        event: Event::from_tag(bytes[0]).ok_or(UnknownTag)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Ok(Reply::Page(entries)))
        }
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn audit_delivery_frames_are_correlated_and_keep_activity_compatible() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let mut request = encode_delivery_request(id, vault);
        assert_eq!(
            decode_command(&request),
            Ok(Command::AuditDelivery { id, vault })
        );
        request.push(0);
        assert!(decode_command(&request).is_err());
        let status = Reply::Delivery(DeliveryStatus::Delivered);
        let mut reply = encode_reply(id, Ok(status.clone()));
        assert_eq!(decode_reply(id, &reply), Ok(Ok(status)));
        assert!(decode_reply(RequestId([3; 16]), &reply).is_err());
        reply[wire::HEADER + 1] = 255;
        assert!(decode_reply(id, &reply).is_err());
        let page = Reply::Page(vec![Entry {
            unix_seconds: 42,
            event: Event::KeyRemoved,
        }]);
        assert_eq!(
            decode_reply(id, &encode_reply(id, Ok(page.clone()))),
            Ok(Ok(page))
        );
    }
}
