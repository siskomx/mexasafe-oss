use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{
    coordinator::{AuthenticationAttempt, DocumentTarget, HandoffRoute},
    documents::{
        approval::{Binding, Prepared},
        endpoint::workspace::edit_workspace_budget,
    },
    isolation::windows::{
        LaunchPolicy, SuspendedProcess,
        named_workspace::{RunningWorkspace, WorkspaceLaunch},
    },
    sessions::RevokeReason,
};
use vault_protocol::{SessionId, broker::OpenState, document::Handoff};

use super::{
    edit::{CAPACITY, Edits, WRITE},
    *,
};

pub(super) const PROFILE: ProfileId = ProfileId([31; 16]);
const CRASH_AFTER_DRAFT: u32 = 0x4d58_4843;

pub(super) fn route() -> HandoffRoute {
    HandoffRoute {
        vault: VAULT,
        resource: ROOT_FILE,
        source_profile: WRITE,
        recipient_profile: PROFILE,
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "the test fixture holds one selected helper and its native state"
)]
pub(super) enum Helper {
    Waiting,
    Pending {
        source: DocumentTarget,
        launch: LaunchIdentity,
        version: VersionId,
        attempt: AuthenticationAttempt,
    },
    Running {
        workspace: RunningWorkspace,
        key: Option<CollectionKey>,
        saved_at: Option<Instant>,
        crash_base: Option<VersionId>,
    },
    Finished,
}

impl Helper {
    pub(super) fn queue(
        &mut self,
        authority: &Coordinator,
        edits: &Edits,
        request: Handoff,
    ) -> io::Result<SessionId> {
        if !matches!(self, Self::Waiting) || request.mode != Mode::Edit {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let source = edits.root_source().ok_or(io::ErrorKind::PermissionDenied)?;
        let target = source.target();
        let owner = source.launch_identity();
        let caller = owner.execution();
        authority
            .authorize_handoff_request(caller, target, request)
            .map_err(io_failure)?;
        let launch = owner.for_profile(request.recipient).map_err(io_failure)?;
        let attempt = authority
            .begin_handoff_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution: launch.execution(),
                    vault: VAULT,
                    resources: vec![ROOT_FILE],
                    operations: vec![Operation::View, Operation::Edit],
                    credential: CREDENTIAL,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
                target.session,
                caller,
                request.version,
            )
            .map_err(io_failure)?;
        let session = attempt.session;
        *self = Self::Pending {
            source: target,
            launch,
            version: request.version,
            attempt,
        };
        Ok(session)
    }

    pub(super) fn poll(
        &mut self,
        stage: &Path,
        authority: &Arc<Coordinator>,
        edits: &mut Edits,
        ledger: &mut Ledger,
        authenticator: &mut SoftwareAuthenticator,
        revoked: bool,
    ) -> io::Result<()> {
        match self {
            Self::Waiting if stage.join("signal/start-helper").is_file() => {
                let source = edits.root_source().ok_or(io::ErrorKind::PermissionDenied)?;
                let target = source.target();
                let caller = source.launch_identity().execution();
                let (version, length) = authority
                    .delivered_workspace_document(caller, target)
                    .map_err(io_failure)?;
                if length != 4
                    || authority
                        .last_open_save(target.session)
                        .map_err(io_failure)?
                        != Some(version)
                {
                    return Err(io::Error::other(
                        "helper input was not the source's confirmed save",
                    ));
                }
                let request = Handoff {
                    version,
                    recipient: PROFILE,
                    mode: Mode::Edit,
                };
                if authority
                    .authorize_handoff_request(
                        caller,
                        target,
                        Handoff {
                            recipient: super::edit::REPLACE,
                            ..request
                        },
                    )
                    .is_ok()
                    || authority
                        .authorize_handoff_request(
                            caller,
                            target,
                            Handoff {
                                version: VersionId([11; 16]),
                                ..request
                            },
                        )
                        .is_ok()
                {
                    return Err(io::Error::other(
                        "an unconfigured recipient or superseded version was admitted",
                    ));
                }
                self.queue(authority, edits, request)?;
            }
            Self::Pending { .. } => {
                let Self::Pending {
                    source: target,
                    launch,
                    version,
                    attempt,
                } = std::mem::replace(self, Self::Finished)
                else {
                    unreachable!();
                };
                if authority
                    .observed_open_state(attempt.session)
                    .map_err(io_failure)?
                    != OpenState::Pending
                {
                    return Ok(());
                }
                let execution = launch.execution();
                let enrollment = ledger.current(CREDENTIAL).map_err(io_failure)?;
                let request = enrollment.request(attempt.challenge).map_err(io_failure)?;
                let assertion = authenticator
                    .assertion(&request)
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                let proof = enrollment
                    .credential
                    .verify(attempt.challenge, enrollment.counter, &request, assertion)
                    .map_err(io_failure)?;
                let resource = ledger
                    .owned_document_resource(ROOT_FILE, CREDENTIAL)
                    .map_err(io_failure)?;
                let prepared = Prepared::verify_named(
                    authority,
                    execution,
                    Binding {
                        target: DocumentTarget {
                            session: attempt.session,
                            ..target
                        },
                        directories: resource.directories,
                        collection: resource.collection,
                        envelope: &resource.envelope,
                        store: Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION)
                            .map_err(io_failure)?,
                    },
                    ledger,
                    proof,
                    authenticator.observe(authority, attempt.session),
                    ROOT_NAME,
                )
                .map_err(io_failure)?;
                let key = authenticator
                    .recipient_key([10; 32])
                    .unwrap_collection(resource.collection, &resource.envelope)
                    .map_err(io_failure)?;
                let volume = edits.pool.acquire_with_scratch(stage, 0, None)?;
                let path = volume.document_path(ROOT_NAME)?;
                let crash = stage.join("helper-crash-before-replace").is_file();
                let mut arguments =
                    vec![path.to_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned()];
                if crash {
                    arguments.push("--crash-before-replace".into());
                }
                let child = SuspendedProcess::start_with_policy(
                    launch,
                    &stage.join("HandoffHelper.exe"),
                    &stage.join("work"),
                    LaunchPolicy {
                        arguments,
                        ..Default::default()
                    },
                )
                .map_err(io_failure)?;
                let document = prepared.activate_reader(authority).map_err(io_failure)?;
                let workspace = child
                    .start_brokered_workspace(
                        Arc::clone(authority),
                        document,
                        WorkspaceLaunch {
                            version,
                            workspace_name: None,
                            stream_capacity: u64::from(CAPACITY),
                            workspace_budget: edit_workspace_budget(CAPACITY, true),
                            view_scratch: false,
                            request_timeout_ms: 5_000,
                            volume,
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            launch_observation: None,
                        },
                    )
                    .map_err(io_failure)?;
                if ledger.current(CREDENTIAL).map_err(io_failure)?.counter != enrollment.counter + 1
                {
                    return Err(io::Error::other(
                        "helper approval did not advance the software credential",
                    ));
                }
                *self = Self::Running {
                    workspace,
                    key: Some(key),
                    saved_at: None,
                    crash_base: crash.then_some(version),
                };
            }
            Self::Running {
                workspace,
                key,
                crash_base: Some(version),
                ..
            } => {
                if authority
                    .last_open_save(workspace.target().session)
                    .map_err(io_failure)?
                    .is_some()
                {
                    return Err(io::Error::other("crashing helper published a save"));
                }
                if !workspace.has_stopped().map_err(io_failure)? {
                    return Ok(());
                }
                let exit = workspace.fixture_exit_code(Duration::ZERO);
                if exit != Some(CRASH_AFTER_DRAFT) {
                    return Err(io::Error::other(format!(
                        "helper stopped before verifying its replacement draft: {exit:?}"
                    )));
                }
                authority
                    .revoke_exited_worker(workspace.target().session, true)
                    .map_err(io_failure)?;
                if workspace
                    .poll_shutdown(RevokeReason::IsolationFailed)
                    .map_err(io_failure)?
                {
                    let caller = workspace.launch_identity().execution();
                    if authority.authorize_view(caller, workspace.target()).is_ok() {
                        return Err(io::Error::other("crashed helper retained access"));
                    }
                    authority
                        .finish_cleanup(workspace.target().session)
                        .map_err(io_failure)?;
                    verify_root(
                        stage,
                        key.as_ref().ok_or(io::ErrorKind::PermissionDenied)?,
                        *version,
                        b"edit",
                    )?;
                    let source = edits.root_source().ok_or(io::ErrorKind::NotFound)?;
                    authority
                        .authorize_view(source.launch_identity().execution(), source.target())
                        .map_err(io_failure)?;
                    fs::write(stage.join("helper.crash-verified"), b"verified")?;
                    *self = Self::Finished;
                }
            }
            Self::Running { workspace, key, .. } if revoked => {
                if key.is_some() {
                    return Err(io::Error::other(
                        "source revoked before a helper save was verified",
                    ));
                }
                if workspace
                    .poll_shutdown(RevokeReason::UserLocked)
                    .map_err(io_failure)?
                {
                    fs::write(stage.join("helper.job-empty"), b"empty")?;
                }
            }
            Self::Running {
                workspace,
                key: slot @ Some(_),
                saved_at,
                ..
            } => {
                if workspace.has_stopped().map_err(io_failure)? {
                    return Err(io::Error::other(format!(
                        "helper exited: {:?}",
                        workspace.fixture_exit_code(Duration::ZERO)
                    )));
                }
                if let Some(version) = authority
                    .last_open_save(workspace.target().session)
                    .map_err(io_failure)?
                {
                    if saved_at.get_or_insert_with(Instant::now).elapsed()
                        < Duration::from_millis(400)
                    {
                        return Ok(());
                    }
                    let key = slot.take().ok_or(io::ErrorKind::PermissionDenied)?;
                    verify_root(stage, &key, version, b"help")?;
                    fs::write(stage.join("helper.committed"), b"verified")?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn revoke_source(&self, authority: &Coordinator, edits: &Edits) -> io::Result<()> {
        let Self::Running {
            workspace,
            key: None,
            ..
        } = self
        else {
            return Err(io::Error::other(
                "source revocation requires a confirmed helper save",
            ));
        };
        let source = edits.root_source().ok_or(io::ErrorKind::PermissionDenied)?;
        let caller = workspace.launch_identity().execution();
        authority
            .authorize_view(caller, workspace.target())
            .map_err(io_failure)?;
        authority
            .revoke(source.target().session, RevokeReason::UserLocked)
            .map_err(io_failure)?;
        if authority.authorize_view(caller, workspace.target()).is_ok() {
            return Err(io::Error::other(
                "helper retained access after its source was revoked",
            ));
        }
        Ok(())
    }
}

fn verify_root(
    stage: &Path,
    key: &CollectionKey,
    version: VersionId,
    expected: &[u8],
) -> io::Result<()> {
    let store =
        Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION).map_err(io_failure)?;
    let head = store
        .head(key)
        .map_err(io_failure)?
        .ok_or(io::ErrorKind::NotFound)?;
    let entries = store.read_directory(key, head.root).map_err(io_failure)?;
    let entry = entries.iter().find(|entry| matches!(entry.target, Target::File { object, version: saved, .. } if object == ROOT_FILE && saved == version)).ok_or(io::ErrorKind::InvalidData)?;
    let mut bytes = Vec::new();
    store
        .read_object(key, &entry.target, &mut bytes)
        .map_err(io_failure)?;
    if bytes != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}
