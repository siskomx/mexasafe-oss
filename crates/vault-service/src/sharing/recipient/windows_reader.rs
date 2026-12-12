//! Publish a shared view only to the exact isolated Windows reader.

use std::{
    io::{self, Write},
    os::windows::io::AsHandle,
    path::Path,
    sync::Arc,
    time::Instant,
};

use vault_protocol::{
    ProfileId, SessionId, broker::Mode, sharing::protected_folder_evidence::PROTECTED_SHARE_PROFILE,
};

use super::{
    Coordinator, ExchangeError, SharedDocumentClient, SharedDocumentMonitor, SharedHostDeadline,
    SharedRead,
};
use crate::{
    coordinator::DocumentTarget,
    documents::{
        DocumentError,
        endpoint::{AdapterStage, private_encrypted_stage},
    },
    ipc::windows::ReadyEncryptedAdapterStage,
    isolation::windows::{AdapterReadHandle, AdapterReaderTarget},
    sessions::{ExecutionIdentity, RevokeReason},
};

pub struct SharedAdapterReadRequest<'a> {
    pub receiver: &'a AdapterReaderTarget,
    pub session: SessionId,
    pub caller: ExecutionIdentity,
    pub directory: &'a Path,
    pub byte_limit: u32,
    pub deadline: Instant,
}

pub(crate) struct SharedSnapshotRequest<'a> {
    pub session: SessionId,
    pub caller: ExecutionIdentity,
    pub directory: &'a Path,
    pub byte_limit: u32,
    pub deadline: Instant,
}

pub(crate) struct StagedSharedSnapshot {
    pub target: DocumentTarget,
    pub caller: ExecutionIdentity,
    pub metadata: SharedRead,
    pub stage: ReadyEncryptedAdapterStage,
    pub monitor: SharedDocumentMonitor,
    pub edit_directory: Option<std::path::PathBuf>,
    pub byte_limit: u32,
}

struct BoundSharedReader<'a> {
    request: SharedAdapterReadRequest<'a>,
    target: DocumentTarget,
    caller: ExecutionIdentity,
    host: Arc<SharedHostDeadline>,
}

impl SharedDocumentClient {
    /// Receive and stage one verified shared view for the pinned process.
    /// The callback sends the handle immediately on its private channel.
    /// Retain the returned monitor for the process worker's lifetime.
    pub fn deliver_broker_document_to_adapter(
        self,
        authority: &Coordinator,
        request: SharedAdapterReadRequest<'_>,
        deliver: impl FnOnce(SharedRead, AdapterReadHandle) -> io::Result<()>,
    ) -> Result<SharedDocumentMonitor, ExchangeError> {
        if self.scope.mode != Mode::View {
            return Err(ExchangeError::WrongDocumentScope);
        }
        let snapshot_request = SharedSnapshotRequest {
            session: request.session,
            caller: request.caller,
            directory: request.directory,
            byte_limit: request.byte_limit,
            deadline: request.deadline,
        };
        let target = self.snapshot_target(&snapshot_request)?;
        let caller = request.caller;
        let reader = BoundSharedReader {
            request,
            target,
            caller,
            host: Arc::clone(&self.host),
        };
        reader.check(authority)?;
        let snapshot = self.stage_shared_snapshot(authority, snapshot_request)?;
        reader.deliver(authority, snapshot.metadata, snapshot.stage, deliver)?;
        Ok(snapshot.monitor)
    }

    fn snapshot_target(
        &self,
        request: &SharedSnapshotRequest<'_>,
    ) -> Result<DocumentTarget, ExchangeError> {
        let identity = self
            .broker_identity
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        if (request.session, request.caller) != (identity.session, identity.execution) {
            return Err(ExchangeError::WrongDocumentScope);
        }
        Ok(DocumentTarget {
            session: identity.session,
            vault: self.scope.vault,
            resource: self.scope.resource,
        })
    }

    /// Stage one host-confirmed snapshot for the verified recipient broker.
    /// This never delivers content or a handle to the approved process.
    pub(crate) fn stage_shared_snapshot(
        mut self,
        authority: &Coordinator,
        request: SharedSnapshotRequest<'_>,
    ) -> Result<StagedSharedSnapshot, ExchangeError> {
        let target = self.snapshot_target(&request)?;
        let edit_directory = (self.scope.mode == Mode::Edit).then(|| request.directory.to_owned());
        if edit_directory.is_some() {
            authority
                .check_shared_document_edit(request.caller, target, &self.host)
                .map_err(ExchangeError::Authority)?;
        }
        let before_deadline = || require_deadline(request.deadline);
        before_deadline().map_err(ExchangeError::Io)?;
        let snapshot = self.receive_broker_snapshot(
            authority,
            request.byte_limit,
            Some(request.deadline),
            |_| private_encrypted_stage(request.directory),
            |stage, _, chunk| {
                before_deadline()?;
                stage.write_all(chunk)
            },
            |metadata, stage, write_limit| Ok((metadata, stage, write_limit)),
        );
        let (metadata, stage, write_limit) = snapshot.inspect_err(|error| {
            // Preserve the specific outcome before dropping the client's host deadline.
            let _ = authority.revoke(
                target.session,
                snapshot_failure_reason(self.scope.profile, error),
            );
        })?;
        before_deadline().map_err(ExchangeError::Io)?;
        authority
            .with_shared_document_view(request.caller, target, &self.host, || ())
            .map_err(ExchangeError::Authority)?;
        let stage = stage.finish().map_err(ExchangeError::Io)?;
        self.snapshot_received = true;
        let monitor = self.monitor_local_session(authority, target.session, request.caller)?;
        Ok(StagedSharedSnapshot {
            target,
            caller: request.caller,
            metadata,
            stage,
            monitor,
            edit_directory,
            byte_limit: write_limit.unwrap_or(request.byte_limit),
        })
    }
}

fn snapshot_failure_reason(profile: ProfileId, error: &ExchangeError) -> RevokeReason {
    match error {
        ExchangeError::ShareRevoked if profile == PROTECTED_SHARE_PROFILE => {
            RevokeReason::ShareAccessRevoked
        }
        ExchangeError::SnapshotTransport(_)
        | ExchangeError::InvalidLeaseFrame
        | ExchangeError::Closed => RevokeReason::SharedHostUnavailable,
        ExchangeError::Document(DocumentError::TooLarge) => RevokeReason::DocumentOverProfileLimit,
        ExchangeError::SnapshotIntegrity => RevokeReason::DocumentIntegrityFailed,
        _ => RevokeReason::IsolationFailed,
    }
}

impl BoundSharedReader<'_> {
    fn check(&self, authority: &Coordinator) -> Result<(), ExchangeError> {
        if !self
            .request
            .receiver
            .matches(self.target.session, self.caller)
        {
            return Err(ExchangeError::WrongDocumentScope);
        }
        self.before_deadline().map_err(ExchangeError::Io)?;
        authority
            .with_shared_document_view(self.caller, self.target, &self.host, || ())
            .map_err(ExchangeError::Authority)
    }

    fn deliver(
        &self,
        authority: &Coordinator,
        metadata: SharedRead,
        stage: ReadyEncryptedAdapterStage,
        send: impl FnOnce(SharedRead, AdapterReadHandle) -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        self.check(authority)?;
        let mut duplicated = false;
        let result = authority
            .deliver_shared_reader(self.caller, self.target, &self.host, || {
                self.before_deadline()?;
                let handle = self.request.receiver.duplicate_reader(stage.as_handle())?;
                duplicated = true;
                send(metadata, handle)
            })
            .map_err(ExchangeError::Authority)?
            .map_err(ExchangeError::Io);
        if duplicated && result.is_err() {
            let _ = authority.revoke(self.target.session, RevokeReason::IsolationFailed);
            self.request.receiver.terminate_failed_delivery();
        }
        result
    }

    fn before_deadline(&self) -> io::Result<()> {
        require_deadline(self.request.deadline)
    }
}

fn require_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use std::{
        fs::{self, File},
        io::Read,
        os::windows::io::{FromRawHandle, OwnedHandle, RawHandle},
        time::Duration,
    };
    use vault_core::policy::{Grant, PrincipalId};
    use vault_protocol::{
        Operation, ProfileId, RequestId, ResourceId, VaultId, VersionId, broker::Open,
        sharing::document,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_SYNCHRONIZE,
    };

    use crate::{
        coordinator::{ApprovalIntent, AuthenticationEvidence},
        ipc::windows::service_user_sid,
        sessions::PresenceProfile,
        windows_security::create_service_directory,
    };

    #[test]
    fn protected_snapshot_requires_a_confirmed_revocation_for_the_revoked_status() {
        let protected =
            |error: &ExchangeError| snapshot_failure_reason(PROTECTED_SHARE_PROFILE, error);
        assert_eq!(
            protected(&ExchangeError::ShareRevoked),
            RevokeReason::ShareAccessRevoked
        );
        for error in [
            ExchangeError::Closed,
            ExchangeError::InvalidLeaseFrame,
            ExchangeError::SnapshotTransport(io::ErrorKind::ConnectionReset.into()),
        ] {
            assert_eq!(protected(&error), RevokeReason::SharedHostUnavailable);
        }
        assert_eq!(
            snapshot_failure_reason(ProfileId([5; 16]), &ExchangeError::ShareRevoked),
            RevokeReason::IsolationFailed
        );
    }

    #[test]
    #[ignore = "requires native Windows EFS and a disposable fixed local workspace"]
    fn shared_reader_checks_bound_scope_before_publishing_native_handle() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-shared-reader-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&root).unwrap();
        let workspace = root.join("workspace");
        let directory = create_service_directory(&workspace, &service_user_sid().unwrap()).unwrap();
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let credential = [6; 16];
        let vault = VaultId([7; 16]);
        let resource = ResourceId([8; 16]);
        let authority = Coordinator::new(
            [9; 8],
            1,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let attempt = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent::for_editor(
                    Open {
                        id: RequestId([10; 16]),
                        vault,
                        resource,
                        mode: Mode::View,
                    },
                    caller,
                    credential,
                    PresenceProfile::ConnectionMonitored,
                    u64::MAX,
                ),
            )
            .unwrap();
        let session = attempt.session;
        let target = DocumentTarget {
            session,
            vault,
            resource,
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let host = Arc::new(SharedHostDeadline::new(deadline, None));
        authority
            .bind_shared_host(
                session,
                caller,
                document::Open {
                    vault,
                    resource,
                    profile: caller.profile,
                    mode: Mode::View,
                },
                Arc::clone(&host),
            )
            .unwrap();
        authority
            .activate_reader(
                session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential,
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        // SAFETY: the test opens and owns a real handle to its own process.
        let process = unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!process.is_null());
        let receiver = AdapterReaderTarget::fixture(
            unsafe { OwnedHandle::from_raw_handle(process) },
            session,
            caller,
        );
        let bytes = b"synthetic shared view";
        let metadata = SharedRead {
            version: VersionId([11; 16]),
            length: bytes.len() as u32,
        };
        let mut reader = BoundSharedReader {
            request: SharedAdapterReadRequest {
                receiver: &receiver,
                session,
                caller,
                directory: &workspace,
                byte_limit: metadata.length,
                deadline,
            },
            target,
            caller,
            host: Arc::clone(&host),
        };
        reader.target.session = SessionId([12; 16]);
        assert!(matches!(
            reader.check(&authority),
            Err(ExchangeError::WrongDocumentScope)
        ));
        reader.target = target;
        let stage_file = || {
            let mut stage = private_encrypted_stage(&workspace).unwrap();
            stage.write_all(bytes).unwrap();
            stage.finish().unwrap()
        };
        let staged = stage_file();
        let mut delivered = None;
        reader
            .deliver(&authority, metadata, staged, |actual, handle| {
                assert_eq!(actual, metadata);
                delivered = Some(handle);
                Ok(())
            })
            .unwrap();
        // SAFETY: this fixture deliberately duplicates into its own process.
        // The returned handle is distinct and transferred to this file.
        let mut file =
            unsafe { File::from_raw_handle(delivered.unwrap().value() as usize as RawHandle) };
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, bytes);
        assert!(file.write_all(b"denied").is_err());
        drop(file);

        let staged = stage_file();
        host.close();
        assert!(matches!(
            reader.deliver(&authority, metadata, staged, |_, _| panic!(
                "revoked host delivered a handle"
            )),
            Err(ExchangeError::Authority(_)),
        ));
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
        drop(directory);
        fs::remove_dir_all(root).unwrap();
    }
}
