//! Stage one bounded upload for the approved service worker.

use std::{
    io::{self, Cursor, Read, Seek, Write},
    path::Path,
    time::{Duration, Instant},
};

use crate::{coordinator::DocumentTarget, sessions::ExecutionIdentity};
use vault_core::storage::object::{self, ObjectIdentity, SealedUpload, sealed_length};
use vault_protocol::{
    RequestId, VersionId,
    document::{Command, Failure, MAX_TRANSFER_BYTES, Request, Success},
};

trait UploadBacking: Read + Write + Seek + Send {}
impl<T: Read + Write + Seek + Send> UploadBacking for T {}

const UPLOAD_IDLE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct SaveTransfer {
    pending: Option<Box<Pending>>,
    completed: Option<(ExecutionIdentity, RequestId, VersionId)>,
}

struct Pending {
    caller: ExecutionIdentity,
    begin: RequestId,
    transfer: RequestId,
    expected: VersionId,
    length: u32,
    last_progress: Instant,
    stage: SealedUpload<Box<dyn UploadBacking>>,
}

impl SaveTransfer {
    pub(super) fn expire_idle_upload(&mut self, now: Instant) {
        if self.pending.as_ref().is_some_and(|pending| {
            now.saturating_duration_since(pending.last_progress) >= UPLOAD_IDLE_LIMIT
        }) {
            self.pending = None;
        }
    }

    #[cfg(windows)]
    pub(super) fn large_ready_transfer(&self) -> Option<RequestId> {
        self.pending
            .as_ref()
            .filter(|pending| {
                pending.length > MAX_TRANSFER_BYTES
                    && pending.stage.received() == u64::from(pending.length)
            })
            .map(|pending| pending.transfer)
    }

    pub(super) fn clear_for(&mut self, caller: ExecutionIdentity) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.caller == caller)
        {
            self.pending = None;
        }
        if self.completed.is_some_and(|(owner, _, _)| owner == caller) {
            self.completed = None;
        }
    }

    pub(super) fn handle(
        &mut self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        request: Request<'_>,
        directory: Option<&Path>,
        commit: impl FnOnce(VersionId, u64, &mut dyn Read) -> Result<VersionId, Failure>,
    ) -> Result<Success<'static>, Failure> {
        self.expire_idle_upload(Instant::now());
        match request.command {
            Command::BeginSave { expected, length } => {
                if let Some(pending) = &self.pending {
                    if pending.caller == caller
                        && pending.begin == request.id
                        && pending.expected == expected
                        && pending.length == length
                    {
                        return Ok(progress(pending));
                    }
                    return Err(Failure::InvalidTransfer);
                }
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).map_err(|_| Failure::Unavailable)?;
                if nonce == [0; 16] {
                    return Err(Failure::Unavailable);
                }
                let transfer = RequestId(nonce);
                let identity = ObjectIdentity {
                    vault: target.vault,
                    object: target.resource,
                    version: VersionId(nonce),
                };
                let backing = upload_backing(directory, length)?;
                let stage = SealedUpload::begin(identity, u64::from(length), backing)
                    .map_err(upload_failure)?;
                self.pending = Some(Box::new(Pending {
                    caller,
                    begin: request.id,
                    transfer,
                    expected,
                    length,
                    last_progress: Instant::now(),
                    stage,
                }));
                Ok(Success::SaveProgress {
                    transfer,
                    received: 0,
                })
            }
            Command::SaveChunk {
                transfer,
                offset,
                bytes,
            } => {
                let pending = self.require_pending(caller, transfer)?;
                let offset = u64::from(offset);
                let end = offset
                    .checked_add(bytes.len() as u64)
                    .ok_or(Failure::InvalidTransfer)?;
                if end > u64::from(pending.length) {
                    return Err(Failure::InvalidTransfer);
                }
                let received = pending.stage.received();
                let accepted = if offset == received {
                    pending.stage.append(bytes).map(|()| true)
                } else if end <= received {
                    pending.stage.matches(offset, bytes)
                } else {
                    return Err(Failure::InvalidTransfer);
                };
                match accepted {
                    Ok(true) => {
                        if offset == received {
                            pending.last_progress = Instant::now();
                        }
                        Ok(progress(pending))
                    }
                    Ok(false) => Err(Failure::InvalidTransfer),
                    Err(error) => {
                        self.pending = None;
                        Err(upload_failure(error))
                    }
                }
            }
            Command::CommitSave { transfer } => {
                if let Some((owner, saved, version)) = self.completed
                    && owner == caller
                    && saved == transfer
                {
                    return Ok(Success::Saved { version });
                }
                let pending = self.require_pending(caller, transfer)?;
                if pending.stage.received() != u64::from(pending.length) {
                    return Err(Failure::InvalidTransfer);
                }
                let pending = *self.pending.take().ok_or(Failure::InvalidTransfer)?;
                let mut reader = pending.stage.finish().map_err(upload_failure)?;
                let version = commit(pending.expected, u64::from(pending.length), &mut reader)?;
                self.completed = Some((caller, transfer, version));
                Ok(Success::Saved { version })
            }
            Command::CancelSave { transfer } => {
                if self.pending.is_some() {
                    self.require_pending(caller, transfer)?;
                    self.pending = None;
                }
                Ok(Success::SaveDiscarded)
            }
            _ => Err(Failure::InvalidTransfer),
        }
    }

    fn require_pending(
        &mut self,
        caller: ExecutionIdentity,
        transfer: RequestId,
    ) -> Result<&mut Pending, Failure> {
        self.pending
            .as_deref_mut()
            .filter(|pending| pending.caller == caller && pending.transfer == transfer)
            .ok_or(Failure::InvalidTransfer)
    }
}

fn upload_backing(
    directory: Option<&Path>,
    length: u32,
) -> Result<Box<dyn UploadBacking>, Failure> {
    #[cfg(windows)]
    if length as usize > vault_protocol::document::MAX_CONTENT_BYTES
        && let Some(directory) = directory
    {
        let stage =
            crate::ipc::windows::CiphertextStage::create(directory).map_err(upload_io_failure)?;
        return Ok(Box::new(stage));
    }
    #[cfg(not(windows))]
    let _ = directory;
    if length > MAX_TRANSFER_BYTES {
        return Err(Failure::TooLarge);
    }
    let capacity =
        usize::try_from(sealed_length(u64::from(length)).map_err(|_| Failure::Unavailable)?)
            .map_err(|_| Failure::Unavailable)?;
    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| Failure::Unavailable)?;
    Ok(Box::new(Cursor::new(ciphertext)))
}

fn upload_failure(error: object::Error) -> Failure {
    match error {
        object::Error::Io(error) => upload_io_failure(error),
        _ => Failure::Unavailable,
    }
}

fn upload_io_failure(error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::StorageFull {
        Failure::SaveDiskFull
    } else if super::super::blocked_by_protection(&error) {
        Failure::SaveBlockedByProtection
    } else {
        Failure::Unavailable
    }
}

fn progress(pending: &Pending) -> Success<'static> {
    Success::SaveProgress {
        transfer: pending.transfer,
        received: pending.stage.received() as u32,
    }
}

#[cfg(all(windows, test))]
mod tests {
    use super::*;
    use vault_core::policy::PrincipalId;
    use vault_protocol::{ProfileId, ResourceId, SessionId, VaultId};

    #[test]
    #[ignore = "requires a native Windows fixed local temporary directory without reparse points"]
    fn canceled_file_backed_upload_closes_its_private_stage() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-upload-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let owner = crate::ipc::windows::service_user_sid().unwrap();
        let pin = crate::windows_security::create_service_directory(&root, &owner).unwrap();
        let mut worker = SaveTransfer::default();
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let target = DocumentTarget {
            session: SessionId([6; 16]),
            vault: VaultId([7; 16]),
            resource: ResourceId([8; 16]),
        };
        let mut request = |command| {
            worker
                .handle(
                    caller,
                    target,
                    Request {
                        id: RequestId([9; 16]),
                        session: target.session,
                        command,
                    },
                    Some(&root),
                    |_, _, _| panic!("canceled upload must remain unpublished"),
                )
                .unwrap()
        };
        let content = vec![0x55; vault_protocol::document::MAX_CONTENT_BYTES];
        let Success::SaveProgress {
            transfer,
            received: 0,
        } = request(Command::BeginSave {
            expected: VersionId([10; 16]),
            length: content.len() as u32 + 1,
        })
        else {
            panic!("upload missing its receipt")
        };
        let progress = request(Command::SaveChunk {
            transfer,
            offset: 0,
            bytes: &content,
        });
        assert!(
            matches!(progress, Success::SaveProgress { received, .. } if received as usize == content.len())
        );
        let stage = std::fs::read_dir(&root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(std::fs::File::open(&stage).is_err());
        assert!(matches!(
            request(Command::CancelSave { transfer }),
            Success::SaveDiscarded
        ));
        assert!(!stage.exists());
        drop(pin);
        std::fs::remove_dir(root).unwrap();
    }
}
