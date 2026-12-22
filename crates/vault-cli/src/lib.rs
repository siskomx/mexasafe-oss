//! Shared client validation and installed broker requests.

use std::ffi::OsStr;

#[cfg(windows)]
use vault_protocol::RequestId;
use vault_protocol::{
    ProfileId, ResourceId, VaultId,
    broker::{Mode, OpenReceipt, resources},
    database::Access,
};

#[cfg(windows)]
pub mod association_requests;
#[cfg(windows)]
pub mod enrollment_requests;
#[cfg(windows)]
pub mod inventory_requests;
#[cfg(windows)]
mod local_volume;

#[cfg(windows)]
pub mod app_review;
pub mod migration_link;
#[cfg(windows)]
pub mod offline_material;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod protected_com_stream;
#[cfg(windows)]
pub mod recovery_requests;
#[cfg(windows)]
pub mod restore_requests;
#[cfg(windows)]
pub mod setup_requests;
#[cfg(windows)]
pub mod sharing_requests;

pub fn identifier(value: &OsStr) -> Option<[u8; 16]> {
    let value: &[u8; 32] = value.to_str()?.as_bytes().try_into().ok()?;
    let mut id = [0; 16];
    for (pair, byte) in value.chunks_exact(2).zip(&mut id) {
        let high = char::from(pair[0]).to_digit(16)? as u8;
        let low = char::from(pair[1]).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    Some(id)
}

pub fn folder_resource_ids<T: AsRef<OsStr>>(values: &[T]) -> Result<Vec<[u8; 16]>, &'static str> {
    if !(2..=vault_protocol::folder::MAX_FILES).contains(&values.len()) {
        return Err("Select between two and 256 resources from the same folder.");
    }
    let mut resources = values
        .iter()
        .map(|value| {
            identifier(value.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid resource ID.")
        })
        .collect::<Result<Vec<_>, _>>()?;
    resources.sort_unstable();
    if resources.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("Select each resource once.");
    }
    Ok(resources)
}

pub fn request_open(vault: VaultId, resource: ResourceId, mode: Mode) -> Result<(), &'static str> {
    request_application(vault, resource, mode, None)
}

#[cfg(windows)]
#[derive(Clone, Copy)]
pub enum ServiceStatusError {
    LocalRequest,
    AccountDenied,
    IncompatibleProtocol,
    Unavailable,
    UnverifiedIdentity,
    Unconfirmed,
    UnverifiedRelease,
    ServiceInactive,
}

#[cfg(windows)]
impl ServiceStatusError {
    pub fn message(self) -> &'static str {
        match self {
            Self::LocalRequest => "Could not prepare the service status request.",
            Self::AccountDenied => "The Mexasafe service refused this Windows account.",
            Self::IncompatibleProtocol => {
                "This app and the Mexasafe service versions do not match."
            }
            Self::Unavailable => "The Mexasafe service reported that it is unavailable.",
            Self::UnverifiedIdentity => "The Mexasafe service identity could not be verified.",
            Self::Unconfirmed => "The Mexasafe service did not return a verified status reply.",
            Self::UnverifiedRelease => {
                "The installed service executable could not be verified against its release digest."
            }
            Self::ServiceInactive => "The Windows service has stopped or is changing state.",
        }
    }

    /// Stable support code containing only the local diagnostic category.
    pub fn diagnostic_id(self) -> &'static str {
        match self {
            Self::LocalRequest => "MEX-STATUS-01",
            Self::AccountDenied => "MEX-STATUS-02",
            Self::IncompatibleProtocol => "MEX-STATUS-03",
            Self::Unavailable => "MEX-STATUS-04",
            Self::UnverifiedIdentity => "MEX-STATUS-05",
            Self::Unconfirmed => "MEX-STATUS-06",
            Self::UnverifiedRelease => "MEX-STATUS-07",
            Self::ServiceInactive => "MEX-STATUS-08",
        }
    }
}

#[cfg(windows)]
pub fn probe_service_status() -> Result<(), ServiceStatusError> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        ErrorCode,
        windows::{BrokerOpenError, Error, request_machine_service_status},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| ServiceStatusError::LocalRequest)?;
    match request_machine_service_status(RequestId(id), Instant::now() + Duration::from_secs(5)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(ErrorCode::AccessDenied)) => Err(ServiceStatusError::AccountDenied),
        Ok(Err(ErrorCode::UnsupportedVersion)) => Err(ServiceStatusError::IncompatibleProtocol),
        Ok(Err(ErrorCode::Unavailable)) => Err(ServiceStatusError::Unavailable),
        Err(BrokerOpenError::BeforeSubmission(
            Error::InvalidInstallation | Error::UnexpectedServer | Error::WrongEndpoint,
        )) => Err(ServiceStatusError::UnverifiedIdentity),
        Err(BrokerOpenError::BeforeSubmission(Error::UnverifiedReleaseImage)) => {
            Err(ServiceStatusError::UnverifiedRelease)
        }
        Err(BrokerOpenError::BeforeSubmission(Error::ServiceExited)) => {
            Err(ServiceStatusError::ServiceInactive)
        }
        Err(_) => Err(ServiceStatusError::Unconfirmed),
    }
}

#[cfg(windows)]
pub fn request_vault_activity(
    vault: VaultId,
) -> Result<Vec<vault_protocol::broker::activity::Entry>, &'static str> {
    request_activity(vault, vault_protocol::broker::activity::Filter::Recent)
}

#[cfg(windows)]
pub fn request_policy_revision(
    vault: VaultId,
) -> Result<vault_protocol::broker::domain_review::Revision, &'static str> {
    use vault_protocol::windows::request_machine_policy_revision;
    discovery_with_retry(|id, deadline| request_machine_policy_revision(id, vault, deadline))
        .map_err(|error| match error {
            DiscoveryError::Denied => {
                "Review requires policy management permission for this vault."
            }
            _ => "The Mexasafe service could not confirm the managed access revision.",
        })
}

#[cfg(windows)]
pub fn request_domain_review(
    request: vault_protocol::broker::domain_review::Request,
) -> Result<vault_protocol::broker::domain_review::Page, &'static str> {
    use vault_protocol::windows::request_machine_domain_review;
    discovery_with_retry(|id, deadline| request_machine_domain_review(id, request, deadline))
        .map_err(|error| match error {
            DiscoveryError::Denied => {
                "Review requires policy management permission for this vault."
            }
            _ => "The Mexasafe service could not confirm domain policy for this vault.",
        })
}

#[cfg(windows)]
pub fn request_managed_review(
    mut request: vault_protocol::broker::managed_review::Request,
    review: Option<vault_protocol::RequestId>,
) -> Result<
    (
        vault_protocol::broker::managed_review::Page,
        Option<vault_protocol::RequestId>,
    ),
    &'static str,
> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::{Refusal, managed_review::Kind},
        windows::request_machine_managed_review,
    };

    let id = if let Some(id) = review.filter(|_| request.kind == Kind::Administrators) {
        request.kind = Kind::AdministratorPage;
        id
    } else {
        setup_requests::request_id()?
    };
    let deadline = Instant::now() + Duration::from_secs(16);
    loop {
        let exchange_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
        match request_machine_managed_review(id, request, exchange_deadline) {
            Ok(Ok(Some(page))) => return Ok((page, (request.kind != Kind::History).then_some(id))),
            Ok(Err(Refusal::Denied)) => {
                return Err(
                    "Review requires policy management permission for a configured domain vault.",
                );
            }
            Ok(Ok(None)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(150));
            }
            _ => return Err("The service could not confirm this managed review."),
        }
    }
}

#[cfg(windows)]
pub fn request_audit_delivery(
    vault: VaultId,
) -> Result<vault_protocol::broker::activity::DeliveryStatus, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::{Refusal, activity::Reply},
        windows::request_machine_audit_delivery,
    };
    let id = setup_requests::request_id()?;
    match request_machine_audit_delivery(id, vault, Instant::now() + Duration::from_secs(3)) {
        Ok(Ok(Reply::Delivery(status))) => Ok(status),
        Ok(Err(Refusal::Denied)) => {
            Err("Review requires policy management permission for this vault.")
        }
        _ => Err("The service could not confirm managed audit delivery."),
    }
}

#[cfg(windows)]
pub fn request_backup_verification(vault: VaultId) -> Result<Option<u64>, &'static str> {
    use vault_protocol::broker::activity::{Entry, Event, Filter};

    match request_activity(vault, Filter::BackupVerification)?.as_slice() {
        [] => Ok(None),
        [
            Entry {
                unix_seconds,
                event: Event::BackupVerified,
            },
        ] => Ok(Some(*unix_seconds)),
        _ => Err("The service returned an invalid backup verification result."),
    }
}

#[cfg(windows)]
fn request_activity(
    vault: VaultId,
    filter: vault_protocol::broker::activity::Filter,
) -> Result<Vec<vault_protocol::broker::activity::Entry>, &'static str> {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    use vault_protocol::{
        broker::{Refusal, activity::Reply},
        windows::request_machine_activity,
    };

    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "Could not prepare the activity request.")?;
    if bytes == [0; 16] {
        return Err("Could not prepare the activity request.");
    }
    let id = RequestId(bytes);
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        match request_machine_activity(
            id,
            vault,
            filter,
            deadline.min(Instant::now() + Duration::from_secs(3)),
        ) {
            Ok(Ok(Reply::Page(entries))) => return Ok(entries),
            Ok(Ok(Reply::Pending)) => thread::sleep(Duration::from_millis(150)),
            Ok(Err(Refusal::Denied)) => {
                return Err(
                    "Vault activity is shown only to an account with a security key set up for this vault, or to its administrator.",
                );
            }
            Ok(Err(Refusal::Unavailable)) => {
                return Err("The service could not verify vault activity. Try again shortly.");
            }
            Ok(Ok(Reply::Delivery(_))) | Err(_) => {
                return Err("The service could not confirm vault activity.");
            }
        }
    }
    Err("The service did not return vault activity in time.")
}

#[cfg(windows)]
pub fn request_service_status() -> Result<(), &'static str> {
    probe_service_status().map_err(ServiceStatusError::message)
}

#[cfg(not(windows))]
pub fn request_service_status() -> Result<(), &'static str> {
    Err("Checking service status requires the installed Mexasafe Windows service.")
}

pub fn request_database_open(
    vault: VaultId,
    resource: ResourceId,
    access: Access,
) -> Result<(), &'static str> {
    submit_database_open(vault, resource, access).map(|_| ())
}

#[cfg(windows)]
pub fn submit_database_open(
    vault: VaultId,
    resource: ResourceId,
    access: Access,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::{DatabaseOpen, Refusal},
        windows::{BrokerOpenError, request_machine_database_open},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    let open = DatabaseOpen {
        id: RequestId(id),
        vault,
        resource,
        access,
    };
    let reply = request_machine_database_open(open, Instant::now() + Duration::from_secs(5))
        .map_err(|error| match error {
            BrokerOpenError::BeforeSubmission(_) => "Could not contact the Mexasafe service.",
            BrokerOpenError::Unconfirmed(_) => "The service did not confirm the database open request. Check for a pending approval before retrying.",
        })?;
    reply
        .outcome
        .map(|session| OpenReceipt {
            request: open.id,
            session,
        })
        .map_err(|refusal| match refusal {
            Refusal::Denied => "The service denied the database open request.",
            Refusal::Unavailable => "The service could not queue the database open request.",
        })
}

#[cfg(not(windows))]
pub fn submit_database_open(
    _: VaultId,
    _: ResourceId,
    _: Access,
) -> Result<OpenReceipt, &'static str> {
    Err("Database access requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn submit_open(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    submit_application(vault, resource, mode, None)
}

#[cfg(windows)]
pub fn request_open_last_save(
    receipt: OpenReceipt,
) -> Result<Option<vault_protocol::VersionId>, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{RequestId, broker::Refusal, windows::request_machine_open_last_save};

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    request_machine_open_last_save(
        RequestId(id),
        receipt,
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|_| "The service could not confirm the last save.")?
    .map_err(|error| match error {
        Refusal::Denied => "The open receipt is unavailable for this sign-in.",
        Refusal::Unavailable => "The service could not confirm the last save.",
    })
}

#[cfg(not(windows))]
pub fn request_open_last_save(
    _receipt: OpenReceipt,
) -> Result<Option<vault_protocol::VersionId>, &'static str> {
    Err("Checking a protected save requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn request_open_state(
    receipt: OpenReceipt,
) -> Result<vault_protocol::broker::OpenState, &'static str> {
    inspect_open_receipt(receipt, false)
        .map(|open| open.state)
        .map_err(|_| "The service could not confirm the session status.")
}

#[cfg(windows)]
pub fn observe_open(
    receipt: OpenReceipt,
) -> Result<vault_protocol::broker::OpenObservation, &'static str> {
    inspect_open_receipt(receipt, true)
        .map_err(|_| "The service could not confirm the session status.")
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenStatusError {
    ReceiptDenied,
    UnverifiedRelease,
    Unavailable,
}

#[cfg(windows)]
pub fn inspect_open_receipt(
    receipt: OpenReceipt,
    include_save: bool,
) -> Result<vault_protocol::broker::OpenObservation, OpenStatusError> {
    use std::time::{Duration, Instant};

    inspect_open_receipt_before(
        receipt,
        include_save,
        Instant::now() + Duration::from_secs(5),
    )
}

#[cfg(windows)]
pub fn inspect_open_receipt_before(
    receipt: OpenReceipt,
    include_save: bool,
    deadline: std::time::Instant,
) -> Result<vault_protocol::broker::OpenObservation, OpenStatusError> {
    use vault_protocol::{
        RequestId,
        broker::{OpenObservation, Refusal},
        windows::{
            BrokerOpenError, Error, request_machine_observe_open, request_machine_open_status,
        },
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| OpenStatusError::Unavailable)?;
    let id = RequestId(id);
    let result = if include_save {
        request_machine_observe_open(id, receipt, deadline)
    } else {
        request_machine_open_status(id, receipt, deadline).map(|status| {
            status.map(|state| OpenObservation {
                state,
                last_save: None,
                handoff_resource: None,
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
            })
        })
    };
    match result {
        Ok(Ok(open)) => Ok(open),
        Ok(Err(Refusal::Denied)) => Err(OpenStatusError::ReceiptDenied),
        Err(BrokerOpenError::BeforeSubmission(Error::UnverifiedReleaseImage)) => {
            Err(OpenStatusError::UnverifiedRelease)
        }
        Ok(Err(Refusal::Unavailable)) | Err(_) => Err(OpenStatusError::Unavailable),
    }
}

#[cfg(windows)]
pub fn lock_sign_in() -> Result<(), &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::Refusal,
        windows::{BrokerOpenError, lock_machine_sign_in},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not prepare the lock request.")?;
    if id == [0; 16] {
        return Err("Could not prepare the lock request.");
    }
    match lock_machine_sign_in(RequestId(id), Instant::now() + Duration::from_secs(5)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(Refusal::Denied)) => Err("The service refused to lock this sign-in."),
        Ok(Err(Refusal::Unavailable)) => Err("The service could not lock this sign-in."),
        Err(BrokerOpenError::BeforeSubmission(_)) => Err("Could not reach the installed service."),
        Err(BrokerOpenError::Unconfirmed(_)) => Err("The service could not confirm the lock."),
    }
}

#[cfg(windows)]
pub fn lock_open(receipt: OpenReceipt) -> Result<(), &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{RequestId, broker::Refusal, windows::request_machine_lock_open};

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not prepare the session lock.")?;
    request_machine_lock_open(
        RequestId(id),
        receipt,
        Instant::now() + Duration::from_secs(5),
    )
    .map_err(|_| "The service could not confirm the session lock.")?
    .map_err(|refusal| match refusal {
        Refusal::Denied => "The service refused to lock this open request.",
        Refusal::Unavailable => "The service could not process the session lock.",
    })
}

#[cfg(windows)]
pub fn cancel_open(
    receipt: OpenReceipt,
) -> Result<vault_protocol::broker::OpenCancellation, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{RequestId, broker::Refusal, windows::request_machine_cancel_open};

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not prepare the cancellation request.")?;
    request_machine_cancel_open(
        RequestId(id),
        receipt,
        Instant::now() + Duration::from_secs(5),
    )
    .map_err(|_| "The service could not confirm cancellation. Check the session status.")?
    .map_err(|refusal| match refusal {
        Refusal::Denied => "The service refused cancellation for this open request.",
        Refusal::Unavailable => "The service could not process the cancellation.",
    })
}

#[cfg(not(windows))]
pub fn request_open_state(
    _: OpenReceipt,
) -> Result<vault_protocol::broker::OpenState, &'static str> {
    Err("Checking a protected open requires the installed Mexasafe Windows service.")
}

#[cfg(not(windows))]
pub fn cancel_open(
    _: OpenReceipt,
) -> Result<vault_protocol::broker::OpenCancellation, &'static str> {
    Err("Canceling a protected open requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn request_resources(
    request: vault_protocol::broker::resources::Request,
) -> Result<vault_protocol::broker::resources::Page, &'static str> {
    use vault_protocol::windows::request_machine_resources;

    discovery_with_retry(|id, deadline| request_machine_resources(id, request, deadline)).map_err(
        |error| match error {
            DiscoveryError::RequestId => "Could not create a request ID.",
            DiscoveryError::Transport => {
                "Could not read this vault's files from the Mexasafe service."
            }
            DiscoveryError::Denied => {
                "The Mexasafe service did not allow listing this vault's files."
            }
            DiscoveryError::Unavailable => {
                "The Mexasafe service could not list this vault's files."
            }
        },
    )
}

#[cfg(windows)]
pub fn request_database_resources(
    request: resources::Request,
    access: Access,
) -> Result<resources::Page, &'static str> {
    use vault_protocol::windows::request_machine_database_resources;
    discovery_with_retry(|id, deadline| {
        request_machine_database_resources(id, request, access, deadline)
    })
    .map_err(|error| match error {
        DiscoveryError::RequestId => "Could not create a request ID.",
        DiscoveryError::Transport => "Could not contact the Mexasafe service.",
        DiscoveryError::Denied => "The service denied database discovery for this vault.",
        DiscoveryError::Unavailable => "The service could not list databases.",
    })
}

#[cfg(windows)]
pub fn request_local_vaults(
    after: Option<vault_protocol::VaultId>,
) -> Result<vault_protocol::broker::catalog::Page, &'static str> {
    use vault_protocol::windows::request_machine_local_vaults;

    discovery_with_retry(|id, deadline| request_machine_local_vaults(id, after, deadline)).map_err(
        |error| match error {
            DiscoveryError::RequestId => "Could not prepare the vault list request.",
            DiscoveryError::Transport => {
                "Could not contact the installed Mexasafe service. Check Service status."
            }
            DiscoveryError::Denied => {
                "The service denied vault discovery for this Windows account."
            }
            DiscoveryError::Unavailable => "The service could not list your local vaults.",
        },
    )
}

#[cfg(windows)]
pub fn request_setup_collections(
    request: vault_protocol::broker::catalog::SetupRequest,
) -> Result<vault_protocol::broker::catalog::Page, &'static str> {
    use vault_protocol::windows::request_machine_setup_collections;

    discovery_with_retry(|id, deadline| request_machine_setup_collections(id, request, deadline))
        .map_err(|error| match error {
            DiscoveryError::RequestId => "Could not prepare the collection setup request.",
            DiscoveryError::Transport => "Could not contact the installed Mexasafe service.",
            DiscoveryError::Denied => "The service denied setup discovery for this vault.",
            DiscoveryError::Unavailable => "The service could not list setup collections.",
        })
}

#[cfg(windows)]
pub fn request_profiles(
    request: vault_protocol::broker::profiles::Request,
) -> Result<vault_protocol::broker::profiles::Page, &'static str> {
    request_profiles_for(request, false)
}

#[cfg(windows)]
pub fn request_metadata_profiles(
    request: vault_protocol::broker::profiles::Request,
) -> Result<vault_protocol::broker::profiles::Page, &'static str> {
    request_profiles_for(request, true)
}

#[cfg(windows)]
pub fn request_shared_profiles(
    request: vault_protocol::broker::profiles::Request,
) -> Result<vault_protocol::broker::profiles::Page, &'static str> {
    use vault_protocol::windows::request_machine_shared_profiles;
    discovery_with_retry(|id, deadline| request_machine_shared_profiles(id, request, deadline))
        .map_err(|error| match error {
            DiscoveryError::RequestId => "Could not create a request ID.",
            DiscoveryError::Transport => "Could not contact the Mexasafe service.",
            DiscoveryError::Denied => "The service denied shared access for this file.",
            DiscoveryError::Unavailable => {
                "The service could not list the approved apps for this shared file."
            }
        })
}

#[cfg(windows)]
pub fn request_shared_browse(
    page: resources::Request,
    ticket: Option<vault_protocol::RequestId>,
) -> Result<
    (
        vault_protocol::RequestId,
        vault_protocol::broker::shared_browse::Page,
    ),
    &'static str,
> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{
            Refusal,
            shared_browse::{Reply, Request},
        },
        windows::{BrokerOpenError, request_machine_shared_browse},
    };

    let random = || {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
        (id != [0; 16])
            .then_some(RequestId(id))
            .ok_or("Could not create a request ID.")
    };
    let refused = |refusal| match refusal {
        Refusal::Denied => "The shared browse approval ended or access was denied.",
        Refusal::Unavailable => "The service could not browse this shared vault.",
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let ticket = match ticket {
        Some(ticket) => ticket,
        None => {
            let id = random()?;
            match request_machine_shared_browse(
                id,
                Request {
                    page,
                    ticket: None,
                    disconnect: false,
                },
                Instant::now() + Duration::from_secs(5),
            ) {
                Ok(Ok(Reply::Pending)) | Err(BrokerOpenError::Unconfirmed(_)) => id,
                Ok(Err(error)) => return Err(refused(error)),
                _ => return Err("Could not start shared browsing through the installed service."),
            }
        }
    };
    while Instant::now() < deadline {
        let request = Request {
            page,
            ticket: Some(ticket),
            disconnect: false,
        };
        let window = deadline.min(Instant::now() + Duration::from_secs(5));
        match request_machine_shared_browse(random()?, request, window) {
            Ok(Ok(Reply::Page(page))) => return Ok((ticket, page)),
            Ok(Ok(Reply::Pending)) => std::thread::sleep(Duration::from_millis(250)),
            Ok(Ok(Reply::Disconnected)) => return Err("The shared browse connection ended."),
            Ok(Err(error)) => return Err(refused(error)),
            Err(_) => return Err("The installed service did not confirm the shared file list."),
        }
    }
    Err("The shared browsing request expired.")
}

#[cfg(windows)]
pub fn disconnect_shared_browse(
    vault: vault_protocol::VaultId,
    ticket: vault_protocol::RequestId,
) -> Result<(), &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::broker::{
        resources,
        shared_browse::{Reply, Request},
    };
    let id = crate::setup_requests::request_id()?;
    let request = Request {
        page: resources::Request { vault, after: None },
        ticket: Some(ticket),
        disconnect: true,
    };
    match vault_protocol::windows::request_machine_shared_browse(
        id,
        request,
        Instant::now() + Duration::from_secs(3),
    ) {
        Ok(Ok(Reply::Disconnected)) => Ok(()),
        _ => Err("The service could not confirm disconnection from the shared browse."),
    }
}

#[cfg(windows)]
pub fn check_shared_browse_page(
    page: vault_protocol::broker::resources::Request,
    ticket: vault_protocol::RequestId,
    expected: &vault_protocol::broker::shared_browse::Page,
    deadline: std::time::Instant,
) -> bool {
    use vault_protocol::broker::shared_browse::{Reply, Request};
    let Ok(id) = crate::setup_requests::request_id() else {
        return false;
    };
    let request = Request {
        page,
        ticket: Some(ticket),
        disconnect: false,
    };
    matches!(vault_protocol::windows::request_machine_shared_browse(id, request, deadline),
        Ok(Ok(Reply::Page(current))) if &current == expected)
}

#[cfg(windows)]
fn request_profiles_for(
    request: vault_protocol::broker::profiles::Request,
    metadata: bool,
) -> Result<vault_protocol::broker::profiles::Page, &'static str> {
    use vault_protocol::windows::{request_machine_metadata_profiles, request_machine_profiles};

    discovery_with_retry(|id, deadline| {
        if metadata {
            request_machine_metadata_profiles(id, request, deadline)
        } else {
            request_machine_profiles(id, request, deadline)
        }
    })
    .map_err(|error| match error {
        DiscoveryError::RequestId => "Could not create a request ID.",
        DiscoveryError::Transport => {
            "Could not read application profiles from the Mexasafe service."
        }
        DiscoveryError::Denied => {
            "App access requires a matching vault grant for this file and Windows sign-in."
        }
        DiscoveryError::Unavailable => "The service could not list application profiles.",
    })
}

#[cfg(windows)]
enum DiscoveryError {
    RequestId,
    Transport,
    Denied,
    Unavailable,
}

#[cfg(windows)]
fn discovery_with_retry<T, E>(
    request: impl Fn(
        RequestId,
        std::time::Instant,
    ) -> Result<Result<T, vault_protocol::broker::Refusal>, E>,
) -> Result<T, DiscoveryError> {
    use std::time::{Duration, Instant};
    use vault_protocol::broker::Refusal;

    let deadline = Instant::now() + Duration::from_secs(6);
    let retry = Duration::from_millis(200);
    loop {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| DiscoveryError::RequestId)?;
        if id == [0; 16] {
            return Err(DiscoveryError::RequestId);
        }
        match request(RequestId(id), deadline).map_err(|_| DiscoveryError::Transport)? {
            Ok(page) => return Ok(page),
            Err(Refusal::Denied) => return Err(DiscoveryError::Denied),
            Err(Refusal::Unavailable) if Instant::now() + retry < deadline => {
                std::thread::sleep(retry);
            }
            Err(Refusal::Unavailable) => return Err(DiscoveryError::Unavailable),
        }
    }
}

#[cfg(not(windows))]
pub fn request_profiles(
    _request: vault_protocol::broker::profiles::Request,
) -> Result<vault_protocol::broker::profiles::Page, &'static str> {
    Err("Application discovery requires the installed Mexasafe Windows service.")
}

pub fn request_application(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
    profile: Option<ProfileId>,
) -> Result<(), &'static str> {
    submit_application(vault, resource, mode, profile).map(|_| ())
}

#[cfg(windows)]
pub fn submit_application(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
    profile: Option<ProfileId>,
) -> Result<OpenReceipt, &'static str> {
    submit_application_source(vault, resource, mode, profile, false)
}

#[cfg(windows)]
pub fn resume_edit_checkpoint(
    vault: VaultId,
    resource: ResourceId,
    profile: ProfileId,
) -> Result<OpenReceipt, &'static str> {
    submit_application_source(vault, resource, Mode::Edit, Some(profile), true)
}

#[cfg(windows)]
fn submit_application_source(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
    profile: Option<ProfileId>,
    resume_checkpoint: bool,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{ApplicationOpen, Open, Refusal},
        windows::{BrokerOpenError, Error, request_machine_application_open},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    let request = ApplicationOpen {
        open: Open {
            id: RequestId(id),
            vault,
            resource,
            mode,
        },
        profile,
        resume_checkpoint,
    };
    let reply = request_machine_application_open(request, Instant::now() + Duration::from_secs(5))
        .map_err(|error| match error {
            BrokerOpenError::BeforeSubmission(Error::InvalidInstallation) => {
                "The Mexasafe machine installation metadata could not be verified."
            }
            BrokerOpenError::BeforeSubmission(Error::UnexpectedServer | Error::WrongEndpoint) => {
                "The Mexasafe service identity could not be verified."
            }
            BrokerOpenError::BeforeSubmission(Error::UnverifiedReleaseImage) => {
                ServiceStatusError::UnverifiedRelease.message()
            }
            BrokerOpenError::BeforeSubmission(Error::ServiceExited) => {
                "The Mexasafe service is not running."
            }
            BrokerOpenError::BeforeSubmission(_) => "Could not connect to the Mexasafe service.",
            BrokerOpenError::Unconfirmed(_) => {
                "The service did not confirm the request. Check for a pending approval before retrying."
            }
        })?;
    reply
        .outcome
        .map(|session| OpenReceipt {
            request: RequestId(id),
            session,
        })
        .map_err(|refusal| match refusal {
            Refusal::Denied if resume_checkpoint => {
                "Checkpoint editing is unavailable for the selected file and app."
            }
            Refusal::Denied if profile.is_some() => {
                "The requested execution profile or access is unavailable for this resource."
            }
            Refusal::Denied => "The Mexasafe service denied the open request.",
            Refusal::Unavailable => "The Mexasafe service could not queue the open request.",
        })
}

#[cfg(not(windows))]
pub fn submit_application(
    _vault: VaultId,
    _resource: ResourceId,
    _mode: Mode,
    _profile: Option<ProfileId>,
) -> Result<OpenReceipt, &'static str> {
    Err("Opening a protected resource requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn workspace_handoff_profiles(
    source: OpenReceipt,
    after: Option<ProfileId>,
    version: Option<vault_protocol::VersionId>,
) -> Result<vault_protocol::broker::profiles::WorkspaceHandoffPage, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Refusal, WorkspaceHandoffProfiles},
        windows::request_machine_workspace_handoff_profiles,
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    let request = WorkspaceHandoffProfiles {
        id: RequestId(id),
        source,
        after,
        version,
    };
    request_machine_workspace_handoff_profiles(request, Instant::now() + Duration::from_secs(5))
        .map_err(|_| "The service could not check protected handoff apps.")?
        .map_err(|error| match error {
            Refusal::Denied => {
                "The source version or session is unavailable. Reopen the handoff picker."
            }
            Refusal::Unavailable => "The service could not check protected handoff apps.",
        })
}

#[cfg(windows)]
pub fn submit_workspace_handoff(
    source: OpenReceipt,
    recipient: ProfileId,
    mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    let page = workspace_handoff_profiles(source, None, None)?;
    submit_versioned_workspace_handoff(source, page.version, recipient, mode)
}

#[cfg(windows)]
pub fn submit_versioned_workspace_handoff(
    source: OpenReceipt,
    version: vault_protocol::VersionId,
    recipient: ProfileId,
    mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Refusal, WorkspaceHandoff},
        windows::{BrokerOpenError, request_machine_workspace_handoff},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    let request = WorkspaceHandoff {
        id: RequestId(id),
        source,
        recipient,
        mode,
        version,
    };
    let reply = request_machine_workspace_handoff(request, Instant::now() + Duration::from_secs(5))
        .map_err(|error| match error {
            BrokerOpenError::BeforeSubmission(_) => "Could not connect to the Mexasafe service.",
            BrokerOpenError::Unconfirmed(_) => {
                "The service did not confirm the handoff. Check for a pending approval before retrying."
            }
        })?;
    reply
        .outcome
        .map(|session| OpenReceipt {
            request: request.id,
            session,
        })
        .map_err(|error| match error {
            Refusal::Denied => {
                "The source version or requested handoff is unavailable. Check the source session and choose again."
            }
            Refusal::Unavailable => "The Mexasafe service could not queue the handoff.",
        })
}

#[cfg(not(windows))]
pub fn submit_workspace_handoff(
    _source: OpenReceipt,
    _recipient: ProfileId,
    _mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    Err("A protected app handoff requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn submit_host_snapshot(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Open, Refusal},
        windows::{BrokerOpenError, request_machine_host_snapshot},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    if id == [0; 16] {
        return Err("Could not create a request ID.");
    }
    let request = Open {
        id: RequestId(id),
        vault,
        resource,
        mode,
    };
    let reply = request_machine_host_snapshot(request, Instant::now() + Duration::from_secs(5))
        .map_err(|error| match error {
            BrokerOpenError::BeforeSubmission(_) => "Could not connect to the Mexasafe service.",
            BrokerOpenError::Unconfirmed(_) => "The service did not confirm the hosting request.",
        })?;
    reply
        .outcome
        .map(|session| OpenReceipt {
            request: request.id,
            session,
        })
        .map_err(|error| match error {
            Refusal::Denied => "The service denied hosting for this file and account.",
            Refusal::Unavailable => "The service could not queue the hosting request.",
        })
}

#[cfg(not(windows))]
pub fn submit_host_snapshot(
    _vault: VaultId,
    _resource: ResourceId,
    _mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    Err("Hosting requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn request_host_snapshot_state(
    vault: VaultId,
    resource: ResourceId,
    stop: bool,
) -> Result<vault_protocol::broker::OpenState, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Open, Refusal},
        windows::request_machine_host_snapshot_control,
    };
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    if id == [0; 16] {
        return Err("Could not create a request ID.");
    }
    let open = Open {
        id: RequestId(id),
        vault,
        resource,
        mode: Mode::View,
    };
    request_machine_host_snapshot_control(open, stop, Instant::now() + Duration::from_secs(5))
        .map_err(|_| {
            if stop {
                "The service did not confirm the stop. Refresh hosting status."
            } else {
                "The installed service could not confirm hosting status."
            }
        })?
        .map_err(|refusal| match refusal {
            Refusal::Denied => "Hosting is unavailable for this file and account.",
            Refusal::Unavailable => "The service could not check this file's hosting session.",
        })
}

#[cfg(windows)]
pub fn submit_shared_view(
    vault: VaultId,
    resource: ResourceId,
    profile: ProfileId,
    mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Refusal, SharedView},
        windows::{BrokerOpenError, request_machine_shared_view},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    if id == [0; 16] {
        return Err("Could not create a request ID.");
    }
    let request = SharedView {
        id: RequestId(id),
        vault,
        resource,
        profile,
        mode,
    };
    let reply = request_machine_shared_view(request, Instant::now() + Duration::from_secs(5))
        .map_err(|error| match error {
            BrokerOpenError::BeforeSubmission(_) => "Could not connect to the Mexasafe service.",
            BrokerOpenError::Unconfirmed(_) => {
                "The service did not confirm the shared open request."
            }
        })?;
    reply
        .outcome
        .map(|session| OpenReceipt {
            request: request.id,
            session,
        })
        .map_err(|refusal| match refusal {
            Refusal::Denied => "The requested shared access is unavailable for this file and app.",
            Refusal::Unavailable => "The Mexasafe service could not queue the shared open request.",
        })
}

#[cfg(not(windows))]
pub fn submit_shared_view(
    _vault: VaultId,
    _resource: ResourceId,
    _profile: ProfileId,
    _mode: Mode,
) -> Result<OpenReceipt, &'static str> {
    Err("Opening a shared resource requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn request_export(
    request: vault_protocol::broker::export::Request<'_>,
) -> Result<vault_protocol::broker::export::Receipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{Refusal, export},
        windows::{BrokerOpenError, request_machine_export},
    };

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    if id == [0; 16] {
        return Err("Could not create a request ID.");
    }
    let id = RequestId(id);
    let starting = matches!(request, export::Request::Start(_));
    let ticket = match request {
        export::Request::Start(_) => id,
        export::Request::Status(ticket) | export::Request::VaultStatus { ticket, .. } => ticket,
    };
    match request_machine_export(id, request, Instant::now() + Duration::from_secs(3)) {
        Ok(Ok(receipt)) if receipt.ticket == ticket => Ok(receipt),
        Ok(Err(Refusal::Denied)) if starting => Err("The service denied the export request."),
        Ok(Err(Refusal::Unavailable)) if starting => Err("The service could not queue the export."),
        Err(BrokerOpenError::BeforeSubmission(_)) if starting => {
            Err("Could not submit the export to the installed service.")
        }
        _ => Ok(export::Receipt {
            ticket,
            state: export::State::Unconfirmed,
        }),
    }
}

#[cfg(windows)]
pub fn request_metadata_resources(
    request: resources::Request,
) -> Result<resources::Page, &'static str> {
    use vault_protocol::windows::request_machine_metadata_resources;

    discovery_with_retry(|id, deadline| request_machine_metadata_resources(id, request, deadline))
        .map_err(|error| match error {
            DiscoveryError::RequestId => "Could not create a request ID.",
            DiscoveryError::Transport => {
                "Could not read metadata grants from the Mexasafe service."
            }
            DiscoveryError::Denied => "The service denied metadata discovery for this vault.",
            DiscoveryError::Unavailable => "The service could not list metadata resources.",
        })
}

#[cfg(not(windows))]
pub fn request_metadata_resources(
    _request: resources::Request,
) -> Result<resources::Page, &'static str> {
    Err("Metadata discovery requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn submit_metadata(
    vault: VaultId,
    resource: ResourceId,
    profile: ProfileId,
) -> Result<OpenReceipt, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::{MetadataOpen, Refusal},
        windows::{BrokerOpenError, request_machine_metadata_open},
    };
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    if id == [0; 16] {
        return Err("Could not create a request ID.");
    }
    request_machine_metadata_open(
        MetadataOpen { id: RequestId(id), vault, resource, profile },
        Instant::now() + Duration::from_secs(5),
    )
    .map_err(|error| match error {
        BrokerOpenError::BeforeSubmission(_) => "Could not connect to the Mexasafe service.",
        BrokerOpenError::Unconfirmed(_) => "The service did not confirm metadata intake. Check for a pending approval before retrying.",
    })?
    .outcome
    .map(|session| OpenReceipt { request: RequestId(id), session })
    .map_err(|refusal| match refusal {
        Refusal::Denied => "The requested app or metadata access is unavailable for this resource.",
        Refusal::Unavailable => "The service could not queue the metadata request.",
    })
}

#[cfg(windows)]
pub fn request_metadata(
    vault: VaultId,
    resource: ResourceId,
    profile: ProfileId,
) -> Result<(), &'static str> {
    submit_metadata(vault, resource, profile).map(|_| ())
}

#[cfg(not(windows))]
pub fn request_metadata(
    _vault: VaultId,
    _resource: ResourceId,
    _profile: ProfileId,
) -> Result<(), &'static str> {
    Err("Metadata access requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
pub fn request_folder(
    vault: VaultId,
    profile: ProfileId,
    resources: &[[u8; 16]],
) -> Result<(), &'static str> {
    submit_folder(vault, Some(profile), resources).map(|_| ())
}

#[cfg(windows)]
pub fn submit_folder(
    vault: VaultId,
    profile: Option<ProfileId>,
    resources: &[[u8; 16]],
) -> Result<OpenReceipt, &'static str> {
    use vault_protocol::{broker::FolderOpen, windows::request_machine_folder_open};
    submit_folder_request(false, |id, deadline| {
        request_machine_folder_open(
            FolderOpen {
                id,
                vault,
                profile,
                resources,
            },
            deadline,
        )
    })
    .map_err(FolderIntakeError::message)
}

#[cfg(windows)]
pub fn submit_explorer_folder(
    vault: VaultId,
    resources: &[[u8; 16]],
) -> Result<OpenReceipt, &'static str> {
    submit_explorer_folder_with_outcome(vault, resources).map_err(FolderIntakeError::message)
}

#[cfg(windows)]
pub fn submit_explorer_folder_with_outcome(
    vault: VaultId,
    resources: &[[u8; 16]],
) -> Result<OpenReceipt, FolderIntakeError> {
    use vault_protocol::{broker::FolderOpen, windows::request_machine_explorer_folder_open};
    submit_folder_request(false, |id, deadline| {
        request_machine_explorer_folder_open(
            FolderOpen {
                id,
                vault,
                profile: None,
                resources,
            },
            deadline,
        )
    })
}

#[cfg(windows)]
pub fn submit_migrated_folder(
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
) -> Result<OpenReceipt, &'static str> {
    submit_migrated_folder_with_outcome(vault, profile, collection, anchor)
        .map_err(FolderIntakeError::message)
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderIntakeError {
    RequestId,
    NotSubmitted,
    Unconfirmed,
    Denied,
    Unavailable,
    StillLocking,
}

#[cfg(windows)]
impl FolderIntakeError {
    pub fn message(self) -> &'static str {
        match self {
            Self::RequestId => "Could not create a request ID.",
            Self::NotSubmitted => "Could not submit the folder request to the Mexasafe service.",
            Self::Unconfirmed => {
                "The service did not confirm folder intake. Check for a pending approval before retrying."
            }
            Self::Denied => {
                "The requested app or folder metadata access is unavailable for this batch."
            }
            Self::Unavailable => "Folder approval is temporarily unavailable. Try again shortly.",
            Self::StillLocking => {
                "The protected folder is still locking. Try again when the vault shows as locked."
            }
        }
    }
}

#[cfg(windows)]
pub fn unlock_protected_folder(
    vault: VaultId,
    collection: [u8; 16],
) -> Result<vault_protocol::broker::OpenReceipt, &'static str> {
    use vault_protocol::windows::request_machine_unlock_protected_folder;
    submit_migrated_folder_request(
        vault,
        None,
        collection,
        None,
        request_machine_unlock_protected_folder,
    )
    .map_err(|error| match error {
        FolderIntakeError::Denied => "The service refused to unlock this protected folder.",
        other => other.message(),
    })
}

#[cfg(not(windows))]
pub fn unlock_protected_folder(
    _vault: VaultId,
    _collection: [u8; 16],
) -> Result<vault_protocol::broker::OpenReceipt, &'static str> {
    Err("Protected folders require the installed Windows service.")
}

#[cfg(windows)]
pub fn submit_migrated_folder_with_outcome(
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
) -> Result<OpenReceipt, FolderIntakeError> {
    use vault_protocol::windows::request_machine_migrated_folder_open;
    submit_migrated_folder_request(
        vault,
        profile,
        collection,
        anchor,
        request_machine_migrated_folder_open,
    )
}

#[cfg(windows)]
pub fn submit_explorer_migrated_folder(
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
) -> Result<OpenReceipt, FolderIntakeError> {
    use vault_protocol::windows::request_machine_explorer_migrated_folder_open;
    submit_migrated_folder_request(
        vault,
        profile,
        collection,
        anchor,
        request_machine_explorer_migrated_folder_open,
    )
}

#[cfg(windows)]
pub fn submit_scoped_explorer_migrated_folder(
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
) -> Result<OpenReceipt, FolderIntakeError> {
    use vault_protocol::windows::request_machine_scoped_explorer_migrated_folder_open;
    submit_migrated_folder_request(
        vault,
        profile,
        collection,
        anchor,
        request_machine_scoped_explorer_migrated_folder_open,
    )
}

#[cfg(windows)]
fn submit_migrated_folder_request<R: Into<Option<vault_protocol::broker::Reply>>>(
    vault: VaultId,
    profile: Option<ProfileId>,
    collection: [u8; 16],
    anchor: Option<ResourceId>,
    send: impl Fn(
        vault_protocol::broker::MigratedFolderOpen,
        std::time::Instant,
    ) -> Result<R, vault_protocol::windows::BrokerOpenError>,
) -> Result<OpenReceipt, FolderIntakeError> {
    use vault_protocol::broker::MigratedFolderOpen;
    submit_folder_request(true, |id, deadline| {
        send(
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
}

#[cfg(windows)]
fn submit_folder_request<R: Into<Option<vault_protocol::broker::Reply>>>(
    retry_unavailable: bool,
    send: impl Fn(RequestId, std::time::Instant) -> Result<R, vault_protocol::windows::BrokerOpenError>,
) -> Result<OpenReceipt, FolderIntakeError> {
    use std::time::{Duration, Instant};
    use vault_protocol::{broker::Refusal, windows::BrokerOpenError};

    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| FolderIntakeError::RequestId)?;
    if id == [0; 16] {
        return Err(FolderIntakeError::RequestId);
    }
    let id = RequestId(id);
    let deadline = Instant::now() + Duration::from_secs(if retry_unavailable { 6 } else { 5 });
    let delay = Duration::from_millis(200);
    loop {
        let reply = send(id, deadline)
            .map_err(|error| match error {
                BrokerOpenError::BeforeSubmission(_) => FolderIntakeError::NotSubmitted,
                BrokerOpenError::Unconfirmed(_) => FolderIntakeError::Unconfirmed,
            })?
            .into()
            .ok_or(FolderIntakeError::StillLocking)?;
        match reply.outcome {
            Ok(session) => {
                return Ok(OpenReceipt {
                    request: id,
                    session,
                });
            }
            Err(Refusal::Denied) => {
                return Err(FolderIntakeError::Denied);
            }
            Err(Refusal::Unavailable) if retry_unavailable && Instant::now() + delay < deadline => {
                std::thread::sleep(delay);
            }
            Err(Refusal::Unavailable) => {
                return Err(FolderIntakeError::Unavailable);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn request_folder(
    _vault: VaultId,
    _profile: ProfileId,
    _resources: &[[u8; 16]],
) -> Result<(), &'static str> {
    Err("Folder access requires the installed Mexasafe Windows service.")
}
