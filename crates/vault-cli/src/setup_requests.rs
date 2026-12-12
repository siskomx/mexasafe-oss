//! Submit and poll collection setup requests over the installed broker.

use std::{
    thread,
    time::{Duration, Instant},
};
use vault_protocol::{
    ProfileId, RequestId, ResourceId, VaultId,
    broker::{
        MigratedFolderOpen, Refusal,
        import::{
            FolderCapacity, FolderInventory, FolderVerification, Kind, Request, Start, State,
        },
    },
    windows::{BrokerOpenError, check_machine_migrated_folder, request_machine_setup},
};

use crate::{DiscoveryError, discovery_with_retry, offline_material::OfflineMaterial};

pub fn folder_capacity_message(reason: FolderCapacity) -> &'static str {
    match reason {
        FolderCapacity::DiskSpace => {
            "The vault drive has insufficient free space for this migration and its reserve."
        }
        FolderCapacity::Quota => "The migration exceeds the configured collection storage quota.",
        FolderCapacity::Unknown => {
            "The service could not confirm available space on the vault drive."
        }
    }
}

pub fn start_setup(
    kind: Kind,
    vault: VaultId,
    collection: [u8; 16],
    source: &str,
    material: OfflineMaterial,
    prompt_message: Option<&str>,
) -> Result<State, &'static str> {
    submit(kind, prompt_message, move |id, deadline| {
        request_machine_setup(
            kind,
            id,
            Request::Start(Start {
                vault,
                collection,
                source,
                package: &material.package,
                unlock_key: &material.unlock_key,
            }),
            deadline,
        )
    })
}

pub fn inspect_state(
    kind: Kind,
    vault: VaultId,
    collection: [u8; 16],
) -> Result<State, &'static str> {
    submit(kind, None, |id, deadline| {
        let request = if kind == Kind::Folder {
            Request::InspectFolderProgress { vault, collection }
        } else {
            Request::Inspect { vault, collection }
        };
        request_machine_setup(kind, id, request, deadline)
    })
}

pub fn start_folder(
    vault: VaultId,
    collection: [u8; 16],
    source: &str,
    material: OfflineMaterial,
    fingerprint: Option<[u8; 32]>,
    mut progress: impl FnMut(FolderVerification),
) -> Result<State, &'static str> {
    submit_with_progress(
        Kind::Folder,
        None,
        Some(&mut progress),
        move |id, deadline| {
            let start = Start {
                vault,
                collection,
                source,
                package: &material.package,
                unlock_key: &material.unlock_key,
            };
            request_machine_setup(
                Kind::Folder,
                id,
                fingerprint.map_or(Request::Start(start), |fingerprint| {
                    Request::StartReviewedFolder { start, fingerprint }
                }),
                deadline,
            )
        },
    )
}

pub fn review_folder_inventory(
    vault: VaultId,
    collection: [u8; 16],
    path: &str,
) -> Result<FolderInventory, &'static str> {
    let state = submit(Kind::Folder, None, |id, deadline| {
        request_machine_setup(
            Kind::Folder,
            id,
            Request::ReviewFolderInventory {
                vault,
                collection,
                path,
            },
            deadline,
        )
    })?;
    match state {
        State::FolderInventory(inventory) => Ok(inventory),
        State::NoSetupRecord => Err("The service found no migration checkpoint to compare with."),
        _ => Err("The service could not confirm the inventory for this migration."),
    }
}

pub fn check_folder_view(
    vault: VaultId,
    collection: [u8; 16],
    profile: Option<ProfileId>,
    anchor: Option<ResourceId>,
) -> Result<(), &'static str> {
    discovery_with_retry(|id, deadline| {
        check_machine_migrated_folder(
            MigratedFolderOpen {
                id,
                vault,
                collection,
                profile,
                anchor,
            },
            deadline,
        )
    })
    .map_err(|error| match error {
        DiscoveryError::RequestId => "Could not create a request ID.",
        DiscoveryError::Denied => {
            "The selected folder has no eligible protected view for this account."
        }
        DiscoveryError::Transport | DiscoveryError::Unavailable => {
            "The service could not confirm protected view eligibility."
        }
    })
}

fn submit(
    kind: Kind,
    prompt_message: Option<&str>,
    initial: impl FnOnce(RequestId, Instant) -> Result<Result<State, Refusal>, BrokerOpenError>,
) -> Result<State, &'static str> {
    submit_with_progress(kind, prompt_message, None, initial)
}

fn submit_with_progress(
    kind: Kind,
    prompt_message: Option<&str>,
    mut progress: Option<&mut dyn FnMut(FolderVerification)>,
    initial: impl FnOnce(RequestId, Instant) -> Result<Result<State, Refusal>, BrokerOpenError>,
) -> Result<State, &'static str> {
    let ticket = request_id()?;
    let deadline = Instant::now() + Duration::from_secs(70);
    let next_deadline = || deadline.min(Instant::now() + Duration::from_secs(3));
    let mut reply = initial(ticket, next_deadline());
    let mut querying = false;
    while Instant::now() < deadline {
        match reply {
            Ok(Ok(State::Pending(id))) if id == ticket => {
                if !querying && let Some(message) = prompt_message {
                    println!("{message}");
                }
            }
            Ok(Ok(State::Pending(_))) => break,
            Ok(Ok(State::FolderVerifying(state))) => {
                let Some(report) = progress.as_mut() else {
                    break;
                };
                report(state);
            }
            Ok(Ok(state)) => return Ok(state),
            Ok(Err(Refusal::Denied)) if !querying => {
                return Err("The service denied setup for this collection.");
            }
            Ok(Err(Refusal::Unavailable)) if !querying => {
                return Err("The service could not start collection setup.");
            }
            Ok(Err(_)) => break,
            Err(BrokerOpenError::BeforeSubmission(_)) if !querying => {
                return Err("Could not contact the Mexasafe service.");
            }
            Err(_) => {}
        }
        querying = true;
        thread::sleep(Duration::from_millis(250));
        reply = request_machine_setup(
            kind,
            request_id()?,
            if progress.is_some() {
                Request::FolderVerificationStatus(ticket)
            } else {
                Request::Status(ticket)
            },
            next_deadline(),
        );
    }
    Err(match kind {
        Kind::Document => "The service did not confirm the first-import request.",
        Kind::Sqlite => {
            "The service did not confirm the SQLite setup request. Run sqlite-setup-status."
        }
        Kind::Postgres => {
            "The service did not confirm the PostgreSQL key setup request. Run postgres-setup-status."
        }
        Kind::SqlServer => {
            "The service did not confirm the SQL Server key setup request. Run sqlserver-setup-status."
        }
        Kind::Folder => {
            "The service did not confirm the folder migration request. Run migrate-folder-status."
        }
        Kind::DedicatedRoot => "The service did not confirm creation of the Mexasafe folder.",
    })
}

pub(crate) fn request_id() -> Result<RequestId, &'static str> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a management request ID.")?;
    Ok(RequestId(id))
}
