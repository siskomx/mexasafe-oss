//! Deliver one authenticated ciphertext snapshot in bounded plaintext frames.

use std::{
    io,
    time::{Duration, Instant},
};

use vault_core::storage::object::Snapshot;
use vault_protocol::{VersionId, document::MAX_OPEN_BYTES};
use zeroize::Zeroizing;

use super::{
    super::locate_file, Command, Coordinator, DocumentError, Error, ExecutionIdentity, Failure,
    Request, SessionDocument, Success, Target, failure, respond,
};

const SNAPSHOT_IDLE_LIMIT: Duration = Duration::from_secs(60);

pub(super) struct ReadSnapshot {
    caller: ExecutionIdentity,
    version: VersionId,
    length: u32,
    document: Snapshot,
    next: u32,
    last_progress: Instant,
}

impl SessionDocument {
    pub(super) fn expire_idle_snapshot(&mut self, now: Instant) {
        if self.snapshot.as_ref().is_some_and(|snapshot| {
            now.saturating_duration_since(snapshot.last_progress) >= SNAPSHOT_IDLE_LIMIT
        }) {
            self.snapshot = None;
        }
    }

    pub(super) fn read_snapshot<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: Request<'_>,
        deadline: Option<Instant>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let mut send = Some(send);
        let id = request.id;
        let target = self.endpoint.target;
        if request.session != target.session {
            return respond(id, Err(Failure::AccessDenied), &mut send);
        }
        self.expire_idle_snapshot(Instant::now());
        if authority.authorize_view(caller, target).is_err() {
            if self
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.caller == caller)
            {
                self.snapshot = None;
            }
            return respond(id, Err(Failure::AccessDenied), &mut send);
        }
        match request.command {
            Command::BeginOpen { limit } => {
                self.snapshot = None;
                let limit = self.snapshot_limit(limit);
                let expected = match authority.document_version(caller, target) {
                    Ok(expected) => expected,
                    Err(_) => return respond(id, Err(Failure::AccessDenied), &mut send),
                };
                let location =
                    match locate_file(&self.storage, &self.key, target, &self.endpoint.directories)
                    {
                        Ok(location) => location,
                        Err(error) => {
                            error.revoke_on_integrity_failure(authority, target);
                            return respond(id, Err(failure(error)), &mut send);
                        }
                    };
                let entry = &location.entries[location.file];
                let Target::File {
                    version, length, ..
                } = entry.target
                else {
                    return respond(id, Err(Failure::Unavailable), &mut send);
                };
                if expected.is_some_and(|expected| expected != version) {
                    DocumentError::StaleVersion.revoke_on_open_failure(authority, target);
                    return respond(id, Err(Failure::StaleVersion), &mut send);
                }
                if length > u64::from(limit) {
                    return respond(id, Err(Failure::TooLarge), &mut send);
                }
                let length = length as u32;
                let mut denied = false;
                let check = || {
                    authority.authorize_view(caller, target).map_err(|_| {
                        denied = true;
                        io::Error::from(io::ErrorKind::PermissionDenied)
                    })?;
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Ok(())
                };
                let document = self.capture_snapshot(&entry.target, limit as usize, check);
                let document = match document {
                    Ok(document) => document,
                    Err(_) if denied => return respond(id, Err(Failure::AccessDenied), &mut send),
                    Err(error) => {
                        let error = DocumentError::Storage(error);
                        error.revoke_on_integrity_failure(authority, target);
                        return respond(id, Err(failure(error)), &mut send);
                    }
                };
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return respond(id, Err(Failure::Unavailable), &mut send);
                }
                let editable = authority.authorize_edit(caller, target).is_ok();
                let outcome =
                    authority.deliver_document(caller, target, version, length == 0, || {
                        respond(
                            id,
                            Ok(Success::OpenSnapshot {
                                version,
                                editable,
                                name: entry.name.as_str(),
                                length,
                            }),
                            &mut send,
                        )
                    });
                match outcome {
                    Ok(result) => result?,
                    Err(_) => return respond(id, Err(Failure::AccessDenied), &mut send),
                }
                if length != 0 {
                    self.snapshot = Some(Box::new(ReadSnapshot {
                        caller,
                        version,
                        length,
                        document,
                        next: 0,
                        last_progress: Instant::now(),
                    }));
                }
                Ok(())
            }
            Command::ReadOpen {
                version,
                offset,
                length,
            } => {
                let Some(snapshot) = self.snapshot.as_mut().filter(|snapshot| {
                    snapshot.caller == caller
                        && snapshot.version == version
                        && snapshot.next == offset
                }) else {
                    return respond(id, Err(Failure::InvalidTransfer), &mut send);
                };
                let Some(end) = offset
                    .checked_add(length)
                    .filter(|&end| end <= snapshot.length)
                else {
                    return respond(id, Err(Failure::InvalidTransfer), &mut send);
                };
                let mut bytes = Zeroizing::new(vec![0; length as usize]);
                if snapshot
                    .document
                    .read_range(u64::from(offset), &mut bytes)
                    .is_err()
                {
                    self.snapshot = None;
                    return respond(id, Err(Failure::Unavailable), &mut send);
                }
                let complete = end == snapshot.length;
                let outcome = authority.deliver_document(caller, target, version, complete, || {
                    respond(
                        id,
                        Ok(Success::OpenChunk {
                            version,
                            offset,
                            bytes: &bytes,
                        }),
                        &mut send,
                    )
                });
                match outcome {
                    Ok(Ok(())) => {
                        snapshot.next = end;
                        snapshot.last_progress = Instant::now();
                        if complete {
                            self.snapshot = None;
                        }
                        Ok(())
                    }
                    Ok(Err(error)) => {
                        self.snapshot = None;
                        Err(error)
                    }
                    Err(_) => {
                        self.snapshot = None;
                        respond(id, Err(Failure::AccessDenied), &mut send)
                    }
                }
            }
            _ => respond(id, Err(Failure::InvalidTransfer), &mut send),
        }
    }

    pub(super) fn snapshot_limit(&self, requested: u32) -> u32 {
        #[cfg(windows)]
        if self.transfer_directory.is_some() {
            return requested.min(u32::try_from(self.transfer_limit).unwrap_or(u32::MAX));
        }
        requested.min(MAX_OPEN_BYTES)
    }

    pub(super) fn capture_snapshot(
        &self,
        object: &Target,
        limit: usize,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<Snapshot, vault_core::storage::sqlite::Error> {
        #[cfg(windows)]
        if matches!(object, Target::File { length, .. } if *length > vault_protocol::document::MAX_CONTENT_BYTES as u64)
            && let Some(directory) = &self.transfer_directory
        {
            let stage = crate::ipc::windows::CiphertextStage::create(directory)
                .map_err(vault_core::storage::sqlite::Error::Io)?;
            return self
                .storage
                .snapshot_object_to(&self.key, object, limit, stage, check);
        }
        self.storage
            .snapshot_object(&self.key, object, limit, check)
    }
}

#[cfg(all(windows, test))]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, AuthenticationEvidence, DocumentTarget},
        ipc::windows::service_user_sid,
        sessions::PresenceProfile,
        windows_security::create_service_directory,
    };
    use vault_core::{
        policy::{Grant, PrincipalId},
        storage::{
            envelope::{CollectionIdentity, CollectionKey},
            manifest::{Entry, ManifestId, Name},
            sqlite::Store,
        },
    };
    use vault_protocol::{Operation, ProfileId, RequestId, ResourceId, VaultId, document};

    #[test]
    #[ignore = "requires a native Windows fixed local temporary directory without reparse points"]
    fn large_document_transfers_use_private_backing_and_clean_up() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-large-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        std::fs::create_dir(&root).unwrap();
        let workspace = root.join("workspace");
        let pin = create_service_directory(&workspace, &service_user_sid().unwrap()).unwrap();
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let version = VersionId([8; 16]);
        let scope = CollectionIdentity {
            vault,
            collection: [9; 16],
            key_id: [10; 16],
        };
        let key = CollectionKey::generate(scope).unwrap();
        let mut store = Store::create(&root.join("test.db"), scope).unwrap();
        let content = vec![0x5c; MAX_OPEN_BYTES as usize + 1];
        let file = store
            .stage_object(&key, resource, version, content.len() as u64, &content[..])
            .unwrap();
        let manifest = ManifestId {
            directory: [11; 16],
            revision: [12; 16],
        };
        store
            .stage_directory(
                &key,
                manifest,
                &[Entry {
                    name: Name::new("sample").unwrap(),
                    target: file,
                }],
            )
            .unwrap();
        let prepared = store.prepare(&key, None, manifest).unwrap();
        store.publish(prepared).unwrap();
        let authority = Coordinator::new(
            [13; 8],
            1,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View, Operation::Edit],
            }],
        );
        let attempt = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution: caller,
                    vault,
                    resources: vec![resource],
                    operations: vec![Operation::View, Operation::Edit],
                    credential: [14; 16],
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
            )
            .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: [14; 16],
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        let mut worker = SessionDocument::new(
            DocumentTarget {
                session: attempt.session,
                vault,
                resource,
            },
            Vec::new(),
            store,
            key,
        );
        worker.set_transfer_directory(workspace.clone());
        let mut dispatch = |command, deadline, validate: &mut dyn FnMut(Success<'_>)| {
            let request = Request {
                id: RequestId([15; 16]),
                session: attempt.session,
                command,
            };
            let mut bytes = vec![0; document::MAX_REQUEST_BYTES];
            let length = document::encode_request(&request, &mut bytes).unwrap();
            if matches!(request.command, Command::CommitSave { .. }) {
                assert!(worker.needs_save_commit_window(&bytes[..length]));
            }
            worker
                .dispatch_with_handoff(
                    &authority,
                    caller,
                    &bytes[..length],
                    deadline,
                    |_| panic!("unexpected handoff"),
                    |response| {
                        let outcome = document::decode_response(&request, response)
                            .unwrap()
                            .outcome;
                        if deadline.is_some() {
                            assert!(matches!(outcome, Err(Failure::Unavailable)));
                        } else {
                            validate(outcome.unwrap());
                        }
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
        };
        let begin = || Command::BeginOpen {
            limit: document::MAX_SNAPSHOT_BYTES,
        };
        dispatch(begin(), Some(Instant::now()), &mut |_| {
            panic!("snapshot expired")
        });
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);
        dispatch(begin(), None, &mut |reply| {
            assert!(
                matches!(reply, Success::OpenSnapshot { length, .. } if length as usize == content.len())
            );
        });
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 1);
        for (index, expected) in content.chunks(document::MAX_CONTENT_BYTES).enumerate() {
            let offset = (index * document::MAX_CONTENT_BYTES) as u32;
            dispatch(
                Command::ReadOpen {
                    version,
                    offset,
                    length: expected.len() as u32,
                },
                None,
                &mut |reply| {
                    assert!(matches!(reply, Success::OpenChunk { bytes, .. } if bytes == expected));
                },
            );
        }
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);
        let updated = vec![0x21; document::MAX_TRANSFER_BYTES as usize + 1];
        let mut saved = None;
        for expired in [true, false] {
            let mut transfer = None;
            dispatch(
                Command::BeginSave {
                    expected: version,
                    length: updated.len() as u32,
                },
                None,
                &mut |reply| {
                    let Success::SaveProgress {
                        transfer: token,
                        received: 0,
                    } = reply
                    else {
                        panic!("missing upload receipt");
                    };
                    transfer = Some(token);
                },
            );
            let transfer = transfer.unwrap();
            for (index, bytes) in updated.chunks(document::MAX_CONTENT_BYTES).enumerate() {
                let offset = (index * document::MAX_CONTENT_BYTES) as u32;
                dispatch(
                    Command::SaveChunk {
                        transfer,
                        offset,
                        bytes,
                    },
                    None,
                    &mut |reply| {
                        assert!(
                            matches!(reply, Success::SaveProgress { received, .. } if received == offset + bytes.len() as u32)
                        );
                    },
                );
            }
            assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 1);
            dispatch(
                Command::CommitSave { transfer },
                expired.then(Instant::now),
                &mut |reply| {
                    let Success::Saved { version } = reply else {
                        panic!("save did not publish")
                    };
                    saved = Some(version);
                },
            );
            assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);
        }
        let saved = saved.unwrap();
        assert_ne!(saved, version);
        dispatch(begin(), None, &mut |reply| {
            assert!(
                matches!(reply, Success::OpenSnapshot { version, length, .. } if version == saved && length as usize == updated.len())
            );
        });
        for (index, expected) in updated.chunks(document::MAX_CONTENT_BYTES).enumerate() {
            let offset = (index * document::MAX_CONTENT_BYTES) as u32;
            dispatch(
                Command::ReadOpen {
                    version: saved,
                    offset,
                    length: expected.len() as u32,
                },
                None,
                &mut |reply| {
                    assert!(matches!(reply, Success::OpenChunk { bytes, .. } if bytes == expected));
                },
            );
        }
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);
        drop(worker);
        drop(pin);
        std::fs::remove_dir_all(root).unwrap();
    }
}
