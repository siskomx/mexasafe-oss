use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{
    coordinator::DocumentTarget,
    documents::{
        approval::{Binding, Prepared},
        endpoint::workspace::{edit_workspace_budget, windows::pool::WorkspacePool},
        folder::{FolderApplications, FolderSubmission},
    },
    installed_policy::WorkspaceBackend,
    isolation::windows::{
        LaunchPolicy, SuspendedProcess,
        named_workspace::{RunningWorkspace, WorkspaceLaunch},
    },
    sessions::RevokeReason,
    windows_security::{create_service_directory, open_service_directory},
};
use vault_protocol::{
    SessionId,
    broker::{OpenState, Refusal, profiles},
};

use super::*;

pub(super) const WRITE: ProfileId = ProfileId([17; 16]);
pub(super) const REPLACE: ProfileId = ProfileId([18; 16]);
pub(super) const CAPACITY: u32 = 8192;

pub(super) fn remove_directories(stage: &Path) -> io::Result<()> {
    let owner = service_user_sid().map_err(io_failure)?;
    for leaf in ["mount-a", "mount-b", "mount-c", "mount-d", "work"] {
        let path = stage.join(leaf);
        match open_service_directory(&path, &owner) {
            Ok(directory) => {
                drop(directory);
                fs::remove_dir(&path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) struct Edits {
    pub(super) pool: WorkspacePool,
    pending: Vec<PendingEdit>,
    active: BTreeMap<ResourceId, Edit>,
}

struct PendingEdit {
    target: DocumentTarget,
    launch: LaunchIdentity,
    version: VersionId,
    key: Arc<CollectionKey>,
    credential: [u8; 16],
}

struct Edit {
    running: RunningWorkspace,
    key: Option<Arc<CollectionKey>>,
    committed: Option<Instant>,
    verified: bool,
}

fn scheme(resource: ResourceId) -> Option<(ProfileId, &'static str, &'static str, &'static [u8])> {
    match resource {
        ROOT_FILE => Some((WRITE, "InPlaceEdit", ROOT_NAME, b"edit")),
        CHILD_FILE => Some((REPLACE, "ReplaceEdit", CHILD_NAME, b"swap")),
        SECOND_FILE => Some((WRITE, "InPlaceEdit", SECOND_NAME, b"edit")),
        _ => None,
    }
}

impl Edits {
    pub(super) fn load(stage: &Path, owner: &str) -> io::Result<Option<Self>> {
        if !stage.join("enable-explorer-edits").is_file() {
            return Ok(None);
        }
        create_service_directory(&stage.join("work"), owner)?;
        let slots = 2
            + usize::from(stage.join("secondary-user.sid").is_file())
            + usize::from(stage.join("enable-handoff-helper").is_file());
        let roots = ["mount-a", "mount-b", "mount-c", "mount-d"]
            .into_iter()
            .take(slots)
            .map(|leaf| {
                let path = stage.join(leaf);
                create_service_directory(&path, owner)?;
                Ok::<_, io::Error>((
                    path.to_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned(),
                    WorkspaceBackend::Dokany,
                ))
            });
        Ok(Some(Self {
            pool: WorkspacePool::from_installed(roots.collect::<io::Result<Vec<_>>>()?),
            pending: Vec::new(),
            active: BTreeMap::new(),
        }))
    }

    pub(super) fn discover(request: FolderApplications) -> Result<profiles::Page, Refusal> {
        let (profile, label, _, _) = scheme(request.source.resource).ok_or(Refusal::Denied)?;
        let entries = if request.after.is_none()
            && request
                .approved_apps
                .is_some_and(|apps| apps.get(&profile) == Some(&Mode::Edit))
        {
            vec![profiles::Entry {
                profile,
                label: label.to_owned(),
                edit_granted: true,
                checkpoint_resume: false,
            }]
        } else {
            Vec::new()
        };
        Ok(profiles::Page {
            entries,
            more: false,
        })
    }

    pub(super) fn root_source(&self) -> Option<&RunningWorkspace> {
        self.active
            .get(&ROOT_FILE)
            .filter(|edit| edit.verified)
            .map(|edit| &edit.running)
    }

    pub(super) fn open(
        &mut self,
        stage: &Path,
        authority: &Arc<Coordinator>,
        owner: &LaunchIdentity,
        request: FolderSubmission,
    ) -> Result<SessionId, folder::Failure> {
        let FolderAction::Open(selection) = request.action else {
            return Err(folder::Failure::AccessDenied);
        };
        let (profile, _, _, _) =
            scheme(request.source.resource).ok_or(folder::Failure::AccessDenied)?;
        if selection.profile != profile
            || selection.mode != Mode::Edit
            || self.active.contains_key(&request.source.resource)
            || self
                .pending
                .iter()
                .any(|edit| edit.target.resource == request.source.resource)
        {
            return Err(folder::Failure::AccessDenied);
        }
        let key = request.unlocked_key.ok_or(folder::Failure::AccessDenied)?;
        let secondary = request.source.resource == SECOND_FILE;
        let credential = if secondary {
            super::secondary::CREDENTIAL
        } else {
            CREDENTIAL
        };
        let outcome = (|| {
            let launch = owner.for_profile(profile).map_err(io_failure)?;
            let execution = launch.execution();
            let attempt = authority
                .begin_document_authentication_from_folder(
                    u64::MAX,
                    ApprovalIntent {
                        execution,
                        vault: VAULT,
                        resources: vec![request.source.resource],
                        operations: vec![Operation::View, Operation::Edit],
                        credential,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                    Some(FolderSource {
                        target: request.source,
                        execution: request.caller,
                        version: Some(selection.version),
                    }),
                )
                .map_err(io_failure)?;
            let target = DocumentTarget {
                session: attempt.session,
                vault: VAULT,
                resource: request.source.resource,
            };
            // Reply to Explorer before creating the job and attaching its mount.
            self.pending.push(PendingEdit {
                target,
                launch,
                version: selection.version,
                key,
                credential,
            });
            Ok::<_, io::Error>(target.session)
        })();
        match outcome {
            Ok(session) => Ok(session),
            Err(error) => {
                let _ = fs::write(stage.join("explorer-fixture-edit-error"), error.to_string());
                Err(folder::Failure::Unavailable)
            }
        }
    }

    fn start(
        &mut self,
        stage: &Path,
        authority: &Arc<Coordinator>,
        pending: PendingEdit,
    ) -> io::Result<()> {
        let PendingEdit {
            target,
            launch,
            version,
            key,
            credential,
        } = pending;
        let (_, label, name, _) = scheme(target.resource).ok_or(io::ErrorKind::InvalidInput)?;
        let execution = launch.execution();
        let volume = self.pool.acquire_with_scratch(stage, 0, None)?;
        let path = volume.document_path(name)?;
        let mut arguments = vec![path.to_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned()];
        if target.resource == SECOND_FILE {
            arguments.push("--delay-save".into());
        }
        let document = Prepared::from_unlocked_folder(
            Binding {
                target,
                directories: if target.resource == CHILD_FILE {
                    vec![CHILD_DIRECTORY]
                } else {
                    Vec::new()
                },
                collection: COLLECTION,
                envelope: &[],
                store: Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION)
                    .map_err(io_failure)?,
            },
            Arc::clone(&key),
            execution,
            credential,
            &Name::new(name).map_err(io_failure)?,
            version,
        )
        .map_err(io_failure)?
        .activate_reader(authority)
        .map_err(io_failure)?;
        let running = SuspendedProcess::start_with_policy(
            launch,
            &stage.join(format!("{label}.exe")),
            &stage.join("work"),
            LaunchPolicy {
                arguments,
                ..Default::default()
            },
        )
        .map_err(io_failure)?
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
        self.active.insert(
            target.resource,
            Edit {
                running,
                key: Some(key),
                committed: None,
                verified: false,
            },
        );
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        stage: &Path,
        authority: &Arc<Coordinator>,
        revoked: bool,
        secondary_revoked: bool,
    ) -> io::Result<()> {
        for pending in std::mem::take(&mut self.pending) {
            let session = pending.target.session;
            if authority.observed_open_state(session).map_err(io_failure)? != OpenState::Pending {
                continue;
            }
            if let Err(error) = self.start(stage, authority, pending) {
                let _ = authority.revoke(session, RevokeReason::IsolationFailed);
                let _ = fs::write(stage.join("explorer-fixture-edit-error"), error.to_string());
                return Err(error);
            }
        }
        for (&resource, edit) in &mut self.active {
            let (_, _, name, expected) = scheme(resource).ok_or(io::ErrorKind::InvalidInput)?;
            let revoked = if resource == SECOND_FILE {
                secondary_revoked
            } else {
                revoked
            };
            if revoked {
                edit.key = None;
                if edit
                    .running
                    .poll_shutdown(RevokeReason::UserLocked)
                    .map_err(io_failure)?
                {
                    fs::write(stage.join(format!("{name}.job-empty")), b"empty")?;
                }
            } else if !edit.verified {
                if edit.running.has_stopped().map_err(io_failure)? {
                    return Err(io::Error::other(format!(
                        "{name} edit process exited: {:?}",
                        edit.running.fixture_exit_code(Duration::ZERO)
                    )));
                }
                if let Some(version) = authority
                    .last_open_save(edit.running.target().session)
                    .map_err(io_failure)?
                {
                    // The native fixture exits immediately if it cannot hold a mapping.
                    if edit.committed.get_or_insert_with(Instant::now).elapsed()
                        < Duration::from_millis(400)
                    {
                        continue;
                    }
                    let store = Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION)
                        .map_err(io_failure)?;
                    let key = edit.key.take().ok_or(io::ErrorKind::PermissionDenied)?;
                    let head = store
                        .head(&key)
                        .map_err(io_failure)?
                        .ok_or(io::ErrorKind::NotFound)?;
                    let root = store.read_directory(&key, head.root).map_err(io_failure)?;
                    let entries = if resource == CHILD_FILE {
                        let child = root
                            .iter()
                            .find_map(|entry| match entry.target {
                                Target::Directory(child) => Some(child),
                                _ => None,
                            })
                            .ok_or(io::ErrorKind::NotFound)?;
                        store.read_directory(&key, child).map_err(io_failure)?
                    } else {
                        root
                    };
                    let entry = entries.iter().find(|entry| matches!(entry.target, Target::File { object, version: committed, .. } if object == resource && committed == version)).ok_or(io::ErrorKind::InvalidData)?;
                    let mut bytes = Vec::new();
                    store
                        .read_object(&key, &entry.target, &mut bytes)
                        .map_err(io_failure)?;
                    if bytes != expected {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    fs::write(stage.join(format!("{name}.committed")), b"verified")?;
                    edit.verified = true;
                }
            }
        }
        Ok(())
    }
}
