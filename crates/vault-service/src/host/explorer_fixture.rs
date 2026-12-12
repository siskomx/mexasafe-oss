//! SCM-hosted Explorer transport fixture. This module only exists in test builds.

use std::{collections::BTreeMap, fmt::Debug, fs, io, path::Path};

use vault_core::{
    policy::Grant,
    storage::{
        envelope::{CollectionKey, RecipientIdentity, RecipientKind},
        manifest::{Entry, ManifestId, Name, Target},
        sqlite::Store,
    },
};
use vault_protocol::{Operation, VersionId, broker::Mode, folder};
use zeroize::Zeroizing;

use crate::{
    auth::{
        ledger::{Ledger, LedgerKey, catalog},
        software_authenticator::SoftwareAuthenticator,
    },
    coordinator::{ApprovalIntent, FolderSource},
    documents::{
        approval::{FolderBinding, PreparedFolder},
        folder::FolderAction,
        migration::FolderGrantScope,
    },
    ipc::windows::{LaunchIdentity, endpoint::explorer::Endpoint, service_user_sid},
    sessions::{ExecutionIdentity, PresenceProfile},
};

use super::*;

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
mod edit;

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
mod helper;

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
mod picker;

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
mod secondary;

const VAULT: VaultId = VaultId([2; 16]);
const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VAULT,
    collection: [3; 16],
    key_id: [4; 16],
};
const ROOT_FILE: ResourceId = ResourceId([5; 16]);
const CHILD_FILE: ResourceId = ResourceId([6; 16]);
const ROOT_NAME: &str = "readme.txt";
const CHILD_NAME: &str = "notes.bin";
const CREDENTIAL: [u8; 16] = [7; 16];
const CHILD_DIRECTORY: [u8; 16] = [8; 16];
const SECOND_FILE: ResourceId = ResourceId([21; 16]);
const SECOND_NAME: &str = "survivor";

fn io_failure(error: impl Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

fn binding(
    stage: &Path,
    ledger: &Ledger,
    execution: ExecutionIdentity,
    session: vault_protocol::SessionId,
    child: bool,
) -> io::Result<FolderBinding> {
    let resource = if child { CHILD_FILE } else { ROOT_FILE };
    Ok(FolderBinding {
        session,
        vault: VAULT,
        resources: ledger
            .folder_resources(&[resource], CREDENTIAL, execution.principal)
            .map_err(io_failure)?,
        migrated_path: Some(if child {
            "Schedules".into()
        } else {
            String::new()
        }),
        navigation_only: false,
        mapped_children: if child {
            BTreeMap::new()
        } else {
            BTreeMap::from([(
                "Schedules".into(),
                FolderGrantScope::Direct(vec![CHILD_FILE.0]),
            )])
        },
        store: Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION)
            .map_err(io_failure)?,
    })
}

fn initialize(
    stage: &Path,
    authenticator: &SoftwareAuthenticator,
    dual: bool,
) -> io::Result<(Ledger, CollectionKey)> {
    let mut ledger = Ledger::create(
        &stage.join("explorer-fixture-ledger.sqlite"),
        LedgerKey::from_protected_storage(VAULT, Zeroizing::new([9; 32])),
    )
    .map_err(io_failure)?;
    let prf_input = [10; 32];
    ledger
        .insert(authenticator.enrollment(prf_input))
        .map_err(io_failure)?;
    let key = CollectionKey::generate(COLLECTION).map_err(io_failure)?;
    let envelope = authenticator
        .recipient_key(prf_input)
        .wrap_collection(&key)
        .map_err(io_failure)?;
    let mut store =
        Store::create(&stage.join("explorer-fixture.sqlite"), COLLECTION).map_err(io_failure)?;
    let mut file_entry = |resource, label, directories| {
        let name = Name::new(label).map_err(io_failure)?;
        ledger
            .set_resource(
                resource,
                CREDENTIAL,
                catalog::Resource {
                    name: Name::new(name.as_str()).map_err(io_failure)?,
                    directories,
                    collection: COLLECTION,
                    envelope,
                },
            )
            .map_err(io_failure)?;
        let target = store
            .stage_object(&key, resource, VersionId([11; 16]), 4, &b"test"[..])
            .map_err(io_failure)?;
        Ok::<_, io::Error>(Entry { name, target })
    };
    let child_file = file_entry(CHILD_FILE, CHILD_NAME, vec![CHILD_DIRECTORY])?;
    let root_file = file_entry(ROOT_FILE, ROOT_NAME, Vec::new())?;
    let child = ManifestId {
        directory: CHILD_DIRECTORY,
        revision: [12; 16],
    };
    let root = ManifestId {
        directory: [13; 16],
        revision: [14; 16],
    };
    store
        .stage_directory(&key, child, &[child_file])
        .map_err(io_failure)?;
    let mut root_entries = vec![
        Entry {
            name: Name::new("Schedules").map_err(io_failure)?,
            target: Target::Directory(child),
        },
        root_file,
    ];
    if dual {
        root_entries.push(Entry {
            name: Name::new(SECOND_NAME).map_err(io_failure)?,
            target: store
                .stage_object(&key, SECOND_FILE, VersionId([11; 16]), 4, &b"test"[..])
                .map_err(io_failure)?,
        });
    }
    store
        .stage_directory(&key, root, &root_entries)
        .map_err(io_failure)?;
    let commit = store.prepare(&key, None, root).map_err(io_failure)?;
    store.publish(commit).map_err(io_failure)?;
    Ok((ledger, key))
}

pub(super) fn serve(control: &Control, status: &Status, epoch: [u8; 8]) -> io::Result<()> {
    let executable = std::env::current_exe()?;
    let stage = executable.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !stage
        .file_name()
        .and_then(|part| part.to_str())
        .is_some_and(|name| name.starts_with("MexasafeExplorerBroker-"))
        || !stage.join("enable-explorer-fixture").is_file()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let outcome = run(stage, control, status, epoch);
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let outcome = {
        let cleanup = edit::remove_directories(stage);
        outcome.and(cleanup)
    };
    if let Err(error) = &outcome {
        let _ = fs::write(stage.join("explorer-fixture-error"), error.to_string());
    }
    outcome
}

fn run(stage: &Path, control: &Control, status: &Status, epoch: [u8; 8]) -> io::Result<()> {
    let parent_launch = LaunchIdentity::active_console_fixture().map_err(io_failure)?;
    let child_launch = parent_launch
        .for_profile(ProfileId([15; 16]))
        .map_err(io_failure)?;
    let execution = parent_launch.execution();
    let owner = service_user_sid().map_err(io_failure)?;
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let mut edits = edit::Edits::load(stage, &owner)?;
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let edit_enabled = edits.is_some();
    #[cfg(not(all(feature = "dokany-pilot", mexasafe_native_workspace)))]
    let edit_enabled = false;
    let mut authenticator = SoftwareAuthenticator::new(
        RecipientIdentity {
            vault: VAULT,
            principal: execution.principal,
            kind: RecipientKind::Credential,
            record_id: CREDENTIAL,
            key_id: [16; 16],
        },
        "mexasafe.test",
    );
    let dual = edit_enabled && stage.join("secondary-user.sid").is_file();
    let (mut ledger, key) = initialize(stage, &authenticator, dual)?;
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let mut secondary = dual.then_some(secondary::Secondary::Waiting(key));
    #[cfg(not(all(feature = "dokany-pilot", mexasafe_native_workspace)))]
    drop(key);
    let grants = std::iter::once(Grant {
        principal: execution.principal,
        vault: VAULT,
        resources: vec![ROOT_FILE, CHILD_FILE],
        operations: if edit_enabled {
            vec![Operation::BrowseMetadata, Operation::View, Operation::Edit]
        } else {
            vec![Operation::BrowseMetadata]
        },
    });
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let grants = grants.chain(dual.then(secondary::grant));
    let authority = Coordinator::new(epoch, 10, grants.collect());
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let mut helper = (edit_enabled && stage.join("enable-handoff-helper").is_file())
        .then_some(helper::Helper::Waiting);
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let authority = if helper.is_some() {
        authority.with_handoff_routes(BTreeMap::from([(helper::route(), Mode::Edit)]))
    } else {
        authority
    };
    let authority = std::sync::Arc::new(authority);
    let intent = |execution, resource| ApprovalIntent {
        execution,
        vault: VAULT,
        resources: vec![resource],
        operations: vec![Operation::BrowseMetadata],
        credential: CREDENTIAL,
        presence_profile: PresenceProfile::ConnectionMonitored,
        expires_at: u64::MAX,
    };
    let attempt = authority
        .begin_folder_metadata_authentication(u64::MAX, intent(execution, ROOT_FILE))
        .map_err(io_failure)?;
    authenticator.connect(&authority);
    let enrollment = ledger.current(CREDENTIAL).map_err(io_failure)?;
    let request = enrollment.request(attempt.challenge).map_err(io_failure)?;
    let assertion = authenticator
        .assertion(&request)
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let proof = enrollment
        .credential
        .verify(attempt.challenge, enrollment.counter, &request, assertion)
        .map_err(io_failure)?;
    let apps = BTreeMap::from([(ProfileId([17; 16]), Mode::View)]);
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let apps = if edit_enabled {
        BTreeMap::from([(edit::WRITE, Mode::Edit), (edit::REPLACE, Mode::Edit)])
    } else {
        apps
    };
    let mut root = PreparedFolder::verify(
        &authority,
        execution,
        binding(stage, &ledger, execution, attempt.session, false)?,
        &mut ledger,
        proof,
        authenticator.observe(&authority, attempt.session),
    )
    .map_err(io_failure)?
    .with_approved_apps(apps)
    .for_explorer(true)
    .activate(&authority)
    .map_err(io_failure)?;
    let mut root_pipe = Endpoint::create(&owner, &parent_launch, None).map_err(io_failure)?;
    root_pipe.record_fixture_trace(stage.join("explorer-fixture-root-trace"));
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let mut picker = stage
        .join("enable-handoff-picker")
        .is_file()
        .then(|| picker::Picker::new(stage.join("enable-main-window-picker").is_file()))
        .transpose()?;
    let mut child = None;
    let mut revoked = false;
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    let mut helper_source_revoked = false;
    status.report(SERVICE_RUNNING, NO_ERROR)?;
    loop {
        match control.stop.wait(TICK_MS) {
            Ok(()) => return authority.shutdown().map_err(io_failure),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error),
        }
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        if !helper_source_revoked
            && stage.join("signal/revoke-helper-source").is_file()
            && let Some(helper) = &helper
        {
            helper.revoke_source(&authority, edits.as_ref().ok_or(io::ErrorKind::NotFound)?)?;
            helper_source_revoked = true;
            fs::write(stage.join("helper.source-revoked"), b"denied")?;
        }
        if !revoked
            && stage
                .join("signal")
                .join("disconnect-explorer-fixture")
                .is_file()
        {
            authenticator.disconnect(&authority);
            #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
            if let Some(secondary) = secondary.as_mut() {
                secondary.verify_pending_save(&authority)?;
            }
            fs::write(stage.join("explorer-fixture-locked"), b"locked")?;
            revoked = true;
        }
        if !revoked {
            authenticator.confirm_present(&authority);
        }
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        if let Some(edits) = edits.as_mut() {
            if let Some(helper) = helper.as_mut() {
                helper.poll(
                    stage,
                    &authority,
                    edits,
                    &mut ledger,
                    &mut authenticator,
                    helper_source_revoked,
                )?;
                if let Some(picker) = picker.as_mut() {
                    picker.poll(stage, &authority, &parent_launch, edits, &mut root, helper)?;
                }
            }
            if let Some(secondary) = secondary.as_mut() {
                secondary.poll(stage, &authority, &parent_launch, edits, revoked)?;
            }
            edits.poll(
                stage,
                &authority,
                revoked,
                secondary
                    .as_ref()
                    .is_some_and(secondary::Secondary::is_revoked),
            )?;
        }
        let discover = |applications| {
            #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
            if edit_enabled {
                return edit::Edits::discover(applications);
            }
            let _ = applications;
            Err(vault_protocol::broker::Refusal::Denied)
        };
        root_pipe
            .poll(
                &authority,
                &mut root,
                || true,
                |submission| {
                    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
                    if matches!(&submission.action, FolderAction::Open(_)) {
                        return edits.as_mut().ok_or(folder::Failure::AccessDenied)?.open(
                            stage,
                            &authority,
                            &parent_launch,
                            submission,
                        );
                    }
                    let FolderAction::Child { name, .. } = submission.action else {
                        return Err(folder::Failure::AccessDenied);
                    };
                    if name.as_str() != "Schedules"
                        || !submission.explorer_navigation
                        || child.is_some()
                    {
                        return Err(folder::Failure::AccessDenied);
                    }
                    let (key, apps) = submission
                        .unlocked_key
                        .zip(submission.unlocked_apps)
                        .ok_or(folder::Failure::AccessDenied)?;
                    let next = child_launch.execution();
                    let pending = authority
                        .begin_folder_metadata_with_source(
                            u64::MAX,
                            intent(next, CHILD_FILE),
                            Some(FolderSource {
                                target: submission.source,
                                execution: submission.caller,
                                version: None,
                            }),
                        )
                        .map_err(|error| {
                            let _ = fs::write(
                                stage.join("explorer-fixture-child"),
                                format!("{error:?}"),
                            );
                            folder::Failure::AccessDenied
                        })?;
                    let fork = (|| {
                        let bound = binding(stage, &ledger, next, pending.session, true)?;
                        let folder = PreparedFolder::from_unlocked_navigation(
                            &authority, next, CREDENTIAL, bound, key, apps,
                        )
                        .map_err(io_failure)?
                        .for_explorer(true)
                        .activate(&authority)
                        .map_err(io_failure)?;
                        let mut pipe =
                            Endpoint::create(&owner, &child_launch, Some(pending.session))
                                .map_err(io_failure)?;
                        pipe.record_fixture_trace(stage.join("explorer-fixture-child-trace"));
                        Ok::<_, io::Error>((pipe, folder))
                    })();
                    match fork {
                        Ok(fork) => {
                            let _ = fs::write(
                                stage.join("explorer-fixture-child"),
                                b"child endpoint ready",
                            );
                            child = Some(fork);
                            Ok(pending.session)
                        }
                        Err(error) => {
                            let _ =
                                fs::write(stage.join("explorer-fixture-child"), error.to_string());
                            let _ = authority.cancel_pending_open(pending.session);
                            Err(folder::Failure::Unavailable)
                        }
                    }
                },
                discover,
            )
            .map_err(io_failure)?;
        if let Some((pipe, folder)) = child.as_mut() {
            pipe.poll(
                &authority,
                folder,
                || true,
                |submission| {
                    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
                    if let Some(edits) = edits.as_mut() {
                        return edits.open(stage, &authority, &child_launch, submission);
                    }
                    let _ = submission;
                    Err(folder::Failure::AccessDenied)
                },
                discover,
            )
            .map_err(io_failure)?;
        }
    }
}

#[test]
#[ignore = "requires a disposable Windows VM and its temporary SCM entry"]
fn explorer_software_key_service_fixture() {
    dispatch(Startup::ExplorerFixture).unwrap();
}
