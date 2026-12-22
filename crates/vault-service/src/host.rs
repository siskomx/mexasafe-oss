//! Native Service Control Manager entry point. The callback signals a native
//! event and the service thread owns policy and orderly shutdown.

use std::{
    collections::VecDeque,
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_ALREADY_INITIALIZED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE,
            ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR, WAIT_FAILED,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        System::{
            Power::{
                DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY,
                PowerRegisterSuspendResumeNotification, PowerUnregisterSuspendResumeNotification,
            },
            RemoteDesktop::WTSSESSION_NOTIFICATION,
            Services::{
                RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SESSIONCHANGE,
                SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
                SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
                SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
                SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
                SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
            },
            Threading::{CreateEventW, SetEvent, WaitForMultipleObjects},
        },
        UI::WindowsAndMessaging::{
            DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMECRITICAL, PBT_APMSUSPEND,
            WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
            WTS_SESSION_TERMINATE,
        },
    },
    core::PWSTR,
};

use crate::{
    coordinator::Coordinator, databases::postgres::config::LoginScope, sessions::RevokeReason,
    sharing::HostListener,
};
use vault_core::storage::envelope::CollectionIdentity;
use vault_protocol::{ProfileId, RequestId, ResourceId, VaultId};

mod audit_events;
mod audit_receiver;
mod audit_worker;
pub mod broker;
pub mod companion;
pub mod desktop;
pub mod devices;
#[cfg(test)]
mod explorer_fixture;
mod installed;
pub(crate) mod interactive;
mod shared_host;
mod shared_source;
pub mod workers;

#[cfg(test)]
pub(crate) fn record_sql_fixture_stage(session: vault_protocol::SessionId, stage: &str) {
    if installed::milestone_3_authenticator().is_some() {
        audit_events::record_office_fixture_stage(session.0, stage);
    }
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use audit_events::publish_protected_storage;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use audit_events::publish_workspace_activity;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use audit_events::publish_workspace_delivery_diagnostics;
pub(crate) use audit_events::{
    publish_audit_notice, publish_workspace_helper_started, publish_workspace_launch_failure,
    publish_workspace_process_enrolled, record_hardware_approval,
};
pub(crate) use installed::{
    PreparedWorkspaceTarget, authorize_companion_lease, authorize_signed_in_workspace,
    browser_launch_program, companion_approval_program, companion_profile_program,
    companion_workspace_program, pin_companion_workspace_target, pin_signed_in_workspace_target,
    signed_in_workspace_program,
};

use broker::{Broker, Configuration};
use devices::{Configuration as DeviceConfiguration, Worker as DeviceWorker};

use workers::Runtime;

pub use vault_protocol::broker::SERVICE_NAME;
const PENDING_HINT_MS: u32 = 5_000;
const SESSION_CAPACITY: usize = 64;
const EVENT_CAPACITY: usize = 64;
const TICK_MS: u32 = 20;

// Process-lifetime storage avoids passing a pointer with uncertain callback
// lifetime to SCM. The own-process dispatcher registers only this service.
static CONTROL: OnceLock<Control> = OnceLock::new();

struct Control {
    startup: Mutex<Option<Startup>>,
    stop: Signal,
    wake: Signal,
    changes: Mutex<Changes>,
    failure: AtomicU32,
}

enum Startup {
    Installed {
        #[cfg(test)]
        office_fixture: bool,
    },
    Configured(Box<Configuration>, Option<DeviceConfiguration>),
    #[cfg(test)]
    ExplorerFixture,
}

#[derive(Debug, Eq, PartialEq)]
enum Maintenance {
    Workspace,
    VerifyInstallation,
    CheckUninstallReadiness,
    VerifyApplication(ProfileId),
    VerifyApplicationCandidate(ProfileId, [u8; 32]),
    VerifyApplicationReview(ProfileId, [u8; 32], installed::ApplicationReviewTarget),
    DeclineApplicationReview(VaultId, RequestId),
    VerifySharedBrokerKey,
    VerifySharedHostCertificate,
    Ledger(VaultId),
    Collection(CollectionIdentity),
    ApplyCollectionQuotas(CollectionIdentity),
    PostgresLogin(VaultId, ResourceId, LoginScope),
    SqlServerLogin(
        VaultId,
        ResourceId,
        crate::databases::sql_server::LoginScope,
    ),
    Backup(VaultId),
    VerifyBackup(VaultId),
    VerifyRestoredPolicy(VaultId, [u8; 32]),
    Restore(VaultId),
    ImportRestore(VaultId),
    DiscardRestoreMaterial(VaultId),
    AuditExport(VaultId),
    AuditAcknowledge(VaultId),
    AuditSealLogin(VaultId),
    AuditDeliver(VaultId),
    InitializeAuditReceiver,
    ExportAuditSegment(VaultId, i64),
    RetireExportReceipt(VaultId, RequestId),
    RetireChangeReceipt(VaultId, RequestId),
    RevokeCredential(VaultId, [u8; 16]),
}

pub fn run() -> io::Result<()> {
    dispatch(Startup::Installed {
        #[cfg(test)]
        office_fixture: false,
    })
}

#[cfg(test)]
#[test]
#[ignore = "requires the disposable Office VM and an installed SCM test policy"]
fn installed_office_software_key_fixture() {
    // ADR 0776: run the installed host, its normal broker, and its protected policy.
    dispatch(Startup::Installed {
        office_fixture: true,
    })
    .unwrap();
    installed::report_office_fixture_saves().unwrap();
}

/// Start the installed host with protected deployment policy and an approval
/// provider supplied by the caller.
pub fn run_with_broker(configuration: Configuration) -> io::Result<()> {
    dispatch(Startup::Configured(Box::new(configuration), None))
}

/// Start the configured broker and its managed hardware connection worker.
pub fn run_with_connection_monitor(
    configuration: Configuration,
    devices: DeviceConfiguration,
) -> io::Result<()> {
    dispatch(Startup::Configured(Box::new(configuration), Some(devices)))
}

fn dispatch(startup: Startup) -> io::Result<()> {
    let control = Control {
        startup: Mutex::new(Some(startup)),
        stop: Signal::create(true)?,
        wake: Signal::create(false)?,
        changes: Mutex::new(Changes::new()),
        failure: AtomicU32::new(NO_ERROR),
    };
    CONTROL
        .set(control)
        .map_err(|_| os_error(ERROR_ALREADY_INITIALIZED))?;
    let mut name = service_name();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: this call borrows a nul-terminated name and a table with a
    // terminal null entry. Both remain live until the dispatcher returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let control = CONTROL
        .get()
        .ok_or_else(|| os_error(ERROR_SERVICE_NOT_ACTIVE))?;
    let code = control.failure.load(Ordering::Acquire);
    if code != NO_ERROR {
        return Err(os_error(code));
    }
    Ok(())
}

unsafe extern "system" fn service_main(argc: u32, argv: *mut PWSTR) {
    let Some(control) = CONTROL.get() else {
        return;
    };
    let name = service_name();
    // SAFETY: the name is valid UTF-16. The handler uses static state and no
    // callback context pointer.
    let raw = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handle_control), null()) };
    if raw.is_null() {
        control
            .failure
            .store(error_code(&io::Error::last_os_error()), Ordering::Release);
        return;
    }
    let status = Status(raw);
    // SAFETY: SCM provides argc and argv for this callback. The parser
    // accepts only fixed management forms and copies bounded text.
    let result = unsafe { startup_maintenance(argc, argv) }
        .and_then(|action| serve(control, &status, action));
    #[cfg(test)]
    if let Err(error) = &result {
        installed::report_office_fixture_failure(error);
    }
    let (code, detail) = result.as_ref().err().map_or((NO_ERROR, 0), |error| {
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<installed::ApplicationVerificationFailure>())
            .map_or_else(
                || (error_code(error), 0),
                |failure| (ERROR_SERVICE_SPECIFIC_ERROR, failure.code()),
            )
    });
    control.failure.store(code, Ordering::Release);
    // SCM allows only one STOPPED report for this service status handle.
    if let Err(error) = status.report_fields(SERVICE_STOPPED, code, 0, detail) {
        control.failure.store(error_code(&error), Ordering::Release);
    }
}

unsafe fn startup_maintenance(argc: u32, argv: *mut PWSTR) -> io::Result<Option<Maintenance>> {
    if argc <= 1 {
        return Ok(None);
    }
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    if !matches!(argc, 2..=7) || argv.is_null() {
        return Err(invalid());
    }
    // SAFETY: the caller supplied argc readable entries, including the action.
    let command = unsafe { bounded_argument(*argv.add(1), "verify-shared-host-certificate".len()) }
        .ok_or_else(invalid)?;
    if argc == 2 {
        return match command.as_str() {
            "provision-workspace" => Ok(Some(Maintenance::Workspace)),
            "verify-installation" => Ok(Some(Maintenance::VerifyInstallation)),
            "check-uninstall-readiness" => Ok(Some(Maintenance::CheckUninstallReadiness)),
            "verify-shared-broker-key" => Ok(Some(Maintenance::VerifySharedBrokerKey)),
            "verify-shared-host-certificate" => Ok(Some(Maintenance::VerifySharedHostCertificate)),
            "initialize-audit-receiver" => Ok(Some(Maintenance::InitializeAuditReceiver)),
            _ => Err(invalid()),
        };
    }
    // SAFETY: the remaining command shapes include an opaque ID.
    let target = unsafe { startup_id(*argv.add(2)) }.ok_or_else(invalid)?;
    if argc == 3 && command == "verify-application" {
        return Ok(Some(Maintenance::VerifyApplication(ProfileId(target))));
    }
    if argc == 4 && command == "verify-application-candidate" {
        // SAFETY: this form supplies the approved candidate policy digest.
        let digest = unsafe { bounded_argument(*argv.add(3), 64) }.ok_or_else(invalid)?;
        let digest = crate::installed_policy::hex_bytes::<32>(&digest)
            .filter(|digest| *digest != [0; 32])
            .ok_or_else(invalid)?;
        return Ok(Some(Maintenance::VerifyApplicationCandidate(
            ProfileId(target),
            digest,
        )));
    }
    if matches!(argc, 6 | 7) && command == "verify-application-review" {
        // SAFETY: the argument count guarantees these review arguments are present.
        let digest = unsafe { startup_digest(*argv.add(3)) }.ok_or_else(invalid)?;
        let vault = VaultId(unsafe { startup_id(*argv.add(4)) }.ok_or_else(invalid)?);
        let ticket = RequestId(unsafe { startup_id(*argv.add(5)) }.ok_or_else(invalid)?);
        let package_digest = if argc == 7 {
            Some(unsafe { startup_digest(*argv.add(6)) }.ok_or_else(invalid)?)
        } else {
            None
        };
        return Ok(Some(Maintenance::VerifyApplicationReview(
            ProfileId(target),
            digest,
            installed::ApplicationReviewTarget {
                vault,
                ticket,
                package_digest,
            },
        )));
    }
    let vault = VaultId(target);
    match (argc, command.as_str()) {
        (4, "decline-application-review") => {
            // SAFETY: this command supplies the review ticket as its final argument.
            let ticket = RequestId(unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?);
            Ok(Some(Maintenance::DeclineApplicationReview(vault, ticket)))
        }
        (3, "provision-ledger") => Ok(Some(Maintenance::Ledger(vault))),
        (3, "backup-vault") => Ok(Some(Maintenance::Backup(vault))),
        (3, "verify-vault-backup") => Ok(Some(Maintenance::VerifyBackup(vault))),
        (4, "verify-restored-policy") => {
            // SAFETY: this form supplies the reviewed policy digest as its last argument.
            let digest = unsafe { bounded_argument(*argv.add(3), 64) }.ok_or_else(invalid)?;
            let digest = crate::installed_policy::hex_bytes::<32>(&digest)
                .filter(|digest| *digest != [0; 32])
                .ok_or_else(invalid)?;
            Ok(Some(Maintenance::VerifyRestoredPolicy(vault, digest)))
        }
        (3, "restore-vault") => Ok(Some(Maintenance::Restore(vault))),
        (3, "import-restore") => Ok(Some(Maintenance::ImportRestore(vault))),
        (3, "discard-restore-material") => Ok(Some(Maintenance::DiscardRestoreMaterial(vault))),
        (3, "export-audit") => Ok(Some(Maintenance::AuditExport(vault))),
        (3, "ack-audit") => Ok(Some(Maintenance::AuditAcknowledge(vault))),
        (3, "seal-audit-login") => Ok(Some(Maintenance::AuditSealLogin(vault))),
        (3, "deliver-audit") => Ok(Some(Maintenance::AuditDeliver(vault))),
        (4, "export-audit-segment") => {
            // SAFETY: this form supplies one decimal checkpoint after the vault ID.
            let value = unsafe { bounded_argument(*argv.add(3), 19) }.ok_or_else(invalid)?;
            let previous = value
                .parse::<i64>()
                .ok()
                .filter(|previous| *previous >= 0 && previous.to_string() == value)
                .ok_or_else(invalid)?;
            Ok(Some(Maintenance::ExportAuditSegment(vault, previous)))
        }
        (4, "retire-export-receipt") => {
            // SAFETY: this command supplies the ticket as its final argument.
            let ticket = RequestId(unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?);
            Ok(Some(Maintenance::RetireExportReceipt(vault, ticket)))
        }
        (4, "retire-change-receipt") => {
            // SAFETY: this command supplies the ticket as its final argument.
            let ticket = RequestId(unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?);
            Ok(Some(Maintenance::RetireChangeReceipt(vault, ticket)))
        }
        (4, "revoke-credential") => {
            // SAFETY: this command supplies the exact credential record ID.
            let credential = unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?;
            Ok(Some(Maintenance::RevokeCredential(vault, credential)))
        }
        (5, "seal-postgres-login") => {
            // SAFETY: this command supplies the resource ID and scope selector.
            let resource = ResourceId(unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?);
            let selector = unsafe { bounded_argument(*argv.add(4), "read-write".len()) }
                .ok_or_else(invalid)?;
            let scope = LoginScope::parse(&selector).ok_or_else(invalid)?;
            Ok(Some(Maintenance::PostgresLogin(vault, resource, scope)))
        }
        (5, "seal-sqlserver-login") => {
            // SAFETY: this command supplies an exact resource ID and a bounded scope selector.
            let resource = ResourceId(unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?);
            let selector =
                unsafe { bounded_argument(*argv.add(4), "restore".len()) }.ok_or_else(invalid)?;
            let scope =
                crate::databases::sql_server::LoginScope::parse(&selector).ok_or_else(invalid)?;
            Ok(Some(Maintenance::SqlServerLogin(vault, resource, scope)))
        }
        (5, "provision-collection" | "apply-collection-quotas") => {
            // SAFETY: this command supplies both remaining ID strings.
            let collection = unsafe { startup_id(*argv.add(3)) }.ok_or_else(invalid)?;
            let key_id = unsafe { startup_id(*argv.add(4)) }.ok_or_else(invalid)?;
            let scope = CollectionIdentity {
                vault,
                collection,
                key_id,
            };
            Ok(Some(if command == "apply-collection-quotas" {
                Maintenance::ApplyCollectionQuotas(scope)
            } else {
                Maintenance::Collection(scope)
            }))
        }
        _ => Err(invalid()),
    }
}

unsafe fn startup_id(pointer: PWSTR) -> Option<[u8; 16]> {
    // SAFETY: SCM supplies a terminated argument for this entry.
    crate::installed_policy::id(&unsafe { bounded_argument(pointer, 32) }?)
}

unsafe fn startup_digest(pointer: PWSTR) -> Option<[u8; 32]> {
    // SAFETY: SCM supplies a terminated argument for this entry.
    let digest = crate::installed_policy::hex_bytes(&unsafe { bounded_argument(pointer, 64) }?)?;
    (digest != [0; 32]).then_some(digest)
}

unsafe fn bounded_argument(pointer: PWSTR, maximum: usize) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    let mut value = String::with_capacity(maximum);
    for index in 0..=maximum {
        // SAFETY: the caller supplied a terminated SCM string. We stop
        // at its terminator and inspect at most maximum + 1 units.
        let unit = unsafe { *pointer.add(index) };
        if unit == 0 {
            return Some(value);
        }
        if unit > 0x7f {
            return None;
        }
        value.push(char::from(unit as u8));
    }
    None
}

fn serve(control: &Control, status: &Status, maintenance: Option<Maintenance>) -> io::Result<()> {
    status.report(SERVICE_START_PENDING, NO_ERROR)?;
    let mut epoch = [0; 8];
    getrandom::fill(&mut epoch).map_err(|_| os_error(ERROR_GEN_FAILURE))?;
    let startup = control
        .startup
        .lock()
        .map_err(|_| os_error(ERROR_GEN_FAILURE))?
        .take()
        .ok_or_else(|| os_error(ERROR_ALREADY_INITIALIZED))?;
    if matches!(startup, Startup::Installed { .. })
        && maintenance == Some(Maintenance::CheckUninstallReadiness)
    {
        return run_vault_maintenance(status, installed::check_uninstall_readiness);
    }
    if matches!(startup, Startup::Installed { .. })
        && let Some(policy) = installed::audit_receiver_policy()?
    {
        return match maintenance {
            None => serve_audit_receiver(control, status, policy),
            Some(Maintenance::InitializeAuditReceiver) => {
                run_vault_maintenance(status, move || policy.initialize())
            }
            Some(Maintenance::VerifyInstallation) => {
                run_vault_maintenance(status, move || policy.verify())
            }
            Some(Maintenance::ExportAuditSegment(vault, previous)) => {
                run_vault_maintenance(status, move || policy.export_segment(vault, previous))
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        };
    }
    if let Some(action) = maintenance {
        if !matches!(startup, Startup::Installed { .. }) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        return match action {
            Maintenance::Workspace => installed::provision_workspace(),
            Maintenance::VerifyInstallation => {
                run_vault_maintenance(status, installed::verify_installation)
            }
            Maintenance::CheckUninstallReadiness => Err(io::ErrorKind::InvalidInput.into()),
            Maintenance::VerifyApplication(profile) => {
                run_vault_maintenance(status, || installed::verify_application(profile))
            }
            Maintenance::VerifyApplicationCandidate(profile, digest) => {
                run_vault_maintenance(status, || {
                    installed::verify_application_candidate(profile, digest)
                })
            }
            Maintenance::VerifyApplicationReview(profile, digest, target) => {
                run_vault_maintenance(status, move || {
                    installed::verify_application_review(profile, digest, target)
                })
            }
            Maintenance::DeclineApplicationReview(vault, ticket) => {
                run_vault_maintenance(status, move || {
                    installed::decline_application_review(vault, ticket)
                })
            }
            Maintenance::RevokeCredential(vault, credential) => {
                run_vault_maintenance(status, || installed::revoke_credential(vault, credential))
            }
            Maintenance::VerifySharedBrokerKey => {
                run_vault_maintenance(status, installed::verify_shared_broker_key)
            }
            Maintenance::VerifySharedHostCertificate => {
                run_vault_maintenance(status, installed::verify_shared_host_certificate)
            }
            Maintenance::Ledger(vault) => installed::provision_ledger(vault),
            Maintenance::Collection(scope) => installed::provision_collection(scope),
            Maintenance::ApplyCollectionQuotas(scope) => {
                run_vault_maintenance(status, move || installed::apply_collection_quotas(scope))
            }
            Maintenance::PostgresLogin(vault, resource, scope) => {
                installed::seal_postgres_login(vault, resource, scope)
            }
            Maintenance::SqlServerLogin(vault, resource, scope) => {
                installed::seal_sqlserver_login(vault, resource, scope)
            }
            Maintenance::Backup(vault) => {
                run_vault_maintenance(status, move || installed::backup_vault(vault).map(drop))
            }
            Maintenance::VerifyBackup(vault) => run_vault_maintenance(status, move || {
                use crate::audit_health::Notice;
                let result = installed::verify_vault_backup(vault);
                let notice = if result.is_ok() {
                    Notice::BackupVerified
                } else {
                    Notice::BackupNotVerified
                };
                publish_audit_notice(vault, notice);
                result
            }),
            Maintenance::VerifyRestoredPolicy(vault, digest) => {
                run_vault_maintenance(status, move || {
                    installed::verify_restored_policy(vault, digest)
                })
            }
            Maintenance::Restore(vault) => {
                run_vault_maintenance(status, move || installed::restore_vault(vault))
            }
            Maintenance::ImportRestore(vault) => {
                run_vault_maintenance(status, move || installed::import_restore(vault))
            }
            Maintenance::DiscardRestoreMaterial(vault) => {
                run_vault_maintenance(status, move || installed::discard_restore_material(vault))
            }
            Maintenance::AuditExport(vault) => {
                run_vault_maintenance(status, move || installed::export_database_audit(vault))
            }
            Maintenance::AuditAcknowledge(vault) => run_vault_maintenance(status, move || {
                installed::complete_database_audit(vault, false)
            }),
            Maintenance::AuditSealLogin(vault) => installed::seal_audit_login(vault),
            Maintenance::AuditDeliver(vault) => run_vault_maintenance(status, move || {
                installed::complete_database_audit(vault, true)
            }),
            Maintenance::InitializeAuditReceiver | Maintenance::ExportAuditSegment(_, _) => {
                Err(io::ErrorKind::InvalidInput.into())
            }
            Maintenance::RetireExportReceipt(vault, ticket) => {
                run_vault_maintenance(status, move || {
                    installed::retire_export_receipt(vault, ticket)
                })
            }
            Maintenance::RetireChangeReceipt(vault, ticket) => {
                run_vault_maintenance(status, move || {
                    installed::retire_change_receipt(vault, ticket)
                })
            }
        };
    }
    // ADR 0776: opt in to suspend notifications on Modern Standby as well as
    // traditional sleep. Do not open the broker intake without this binding.
    let _power_notifications = PowerNotifications::register()?;
    let (
        mut configuration,
        devices,
        associations,
        enrollment_grants,
        recovery_grants,
        setup_grants,
        database_setup_grants,
        handoff_routes,
        file_copy_access,
        enrollment,
        audit_targets,
        _application_images,
        shared_host,
        shared_sources,
        workspace_volumes,
    ) = match startup {
        #[cfg(test)]
        Startup::ExplorerFixture => return explorer_fixture::serve(control, status, epoch),
        Startup::Installed {
            #[cfg(test)]
            office_fixture,
        } => {
            #[cfg(not(test))]
            let configuration = installed::load()?;
            #[cfg(test)]
            let configuration = if office_fixture {
                installed::load_office_fixture()?
            } else {
                installed::load()?
            };
            crate::windows_security::publish_broker_process()?;
            let associations = Some(configuration.associations);
            let devices = Some(configuration.devices);
            #[cfg(test)]
            // ADR 0776: the test authenticator registers presence during its verified approval.
            let (associations, devices) = (
                associations.filter(|_| !office_fixture),
                devices.filter(|_| !office_fixture),
            );
            (
                configuration.broker,
                devices,
                associations,
                configuration.enrollment_grants,
                configuration.recovery_grants,
                configuration.setup_grants,
                configuration.database_setup_grants,
                configuration.handoff_routes,
                configuration.file_copy_access,
                Some(configuration.enrollment),
                configuration.audit_targets,
                Some(configuration.application_images),
                configuration.shared_host,
                configuration.shared_sources,
                configuration.workspace_volumes,
            )
        }
        Startup::Configured(configuration, devices) => (
            *configuration,
            devices,
            None,
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
            None,
            Vec::new(),
            None,
            None,
            Default::default(),
            Default::default(),
        ),
    };
    let grants = std::mem::take(&mut configuration.grants);
    let history_grants = configuration
        .catalog
        .iter()
        .flat_map(|catalog| {
            catalog.vaults.iter().flat_map(|(&vault, paths)| {
                paths.history_grants.iter().map(
                    move |(&(principal, collection, key), &permissions)| {
                        ((principal, vault, collection, key), permissions)
                    },
                )
            })
        })
        .collect();
    let mut runtime = Runtime::new(
        Coordinator::with_setup_grants(
            epoch,
            SESSION_CAPACITY,
            grants,
            enrollment_grants,
            recovery_grants,
            setup_grants,
        )
        .with_database_setup_grants(database_setup_grants)
        .with_history_grants(history_grants)
        .with_handoff_routes(handoff_routes)
        .with_file_copy_access(file_copy_access),
    )
    .with_shared_sources(shared_sources)
    .with_workspace_volumes(workspace_volumes);
    let lifecycle_audit = if let Some(catalog) = &configuration.catalog {
        let (sink, worker) =
            audit_worker::lifecycle::Worker::start(std::sync::Arc::clone(catalog))?;
        runtime
            .authority()
            .set_lifecycle_audit(Some(sink))
            .map_err(|_| os_error(ERROR_GEN_FAILURE))?;
        Some(worker)
    } else {
        None
    };
    let audit_delivery = audit_worker::DeliveryHealth::new(&audit_targets);
    let mut broker = Broker::start(
        configuration,
        associations,
        enrollment,
        runtime.shared_authority(),
        audit_delivery.clone(),
    )?;
    let devices = devices
        .map(|configuration| DeviceWorker::start(configuration, runtime.shared_authority()))
        .transpose()?;
    let mut audit = audit_worker::Worker::start(audit_targets, audit_delivery)?;
    let shared_host = shared_host
        .map(|configuration| {
            configuration.start(runtime.shared_authority(), runtime.shared_sources())
        })
        .transpose()?;
    let wait = status.report(SERVICE_RUNNING, NO_ERROR).and_then(|()| {
        process_controls(
            control,
            &mut runtime,
            &mut broker,
            devices.as_ref(),
            audit.as_ref(),
            shared_host.as_ref(),
        )
    });
    broker.cancel_pending_intake(None);
    if let Some(listener) = &shared_host {
        listener.request_stop();
    }
    if let Some(worker) = &devices {
        worker.request_stop();
    }
    if let Some(worker) = &mut audit {
        worker.request_stop();
    }
    let pending = status.report(SERVICE_STOP_PENDING, NO_ERROR);
    let timeout = Duration::from_millis(u64::from(PENDING_HINT_MS));
    let deadline = Instant::now() + timeout;
    let revoked = runtime
        .shutdown(timeout)
        .map_err(|_| os_error(ERROR_GEN_FAILURE));
    let stopped = broker.shutdown(deadline);
    let devices_stopped = devices.map_or(Ok(()), |worker| worker.shutdown(deadline));
    let audit_stopped = audit.map_or(Ok(()), |worker| worker.shutdown(deadline));
    let shared_host_stopped = shared_host.map_or(Ok(()), |worker| worker.shutdown_by(deadline));
    let audit_detached = runtime
        .authority()
        .set_lifecycle_audit(None)
        .map_err(|_| os_error(ERROR_GEN_FAILURE));
    let lifecycle_stopped = lifecycle_audit.map_or(Ok(()), |worker| worker.shutdown(deadline));
    wait.and(pending)
        .and(revoked)
        .and(stopped)
        .and(devices_stopped)
        .and(audit_stopped)
        .and(shared_host_stopped)
        .and(audit_detached)
        .and(lifecycle_stopped)
}

fn serve_audit_receiver(
    control: &Control,
    status: &Status,
    policy: audit_receiver::Policy,
) -> io::Result<()> {
    let listener = policy.start()?;
    status.report(SERVICE_RUNNING, NO_ERROR)?;
    let handles = [
        control.stop.0.as_raw_handle(),
        control.wake.0.as_raw_handle(),
    ];
    let wait = (|| loop {
        listener.require_running()?;
        // SAFETY: Control owns the handles throughout the wait.
        match unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, TICK_MS) }
        {
            WAIT_OBJECT_0 => break Ok(()),
            result if result == WAIT_OBJECT_0 + 1 => {
                let changes = control
                    .changes
                    .lock()
                    .map_err(|_| os_error(ERROR_GEN_FAILURE))?
                    .take();
                if changes.into_iter().any(|change| change.session.is_none()) {
                    listener.disconnect_clients()?;
                }
            }
            WAIT_TIMEOUT => {}
            WAIT_FAILED => break Err(io::Error::last_os_error()),
            _ => break Err(os_error(ERROR_GEN_FAILURE)),
        }
    })();
    listener.request_stop();
    let pending = status.report(SERVICE_STOP_PENDING, NO_ERROR);
    let stopped =
        listener.shutdown_by(Instant::now() + Duration::from_millis(u64::from(PENDING_HINT_MS)));
    wait.and(pending).and(stopped)
}

fn run_vault_maintenance(
    status: &Status,
    action: impl FnOnce() -> io::Result<()> + Send,
) -> io::Result<()> {
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("mexasafe-vault-maintenance".into())
            .spawn_scoped(scope, action)?;
        let mut checkpoint = 2;
        while !worker.is_finished() {
            status.report_checkpoint(SERVICE_START_PENDING, NO_ERROR, checkpoint)?;
            thread::sleep(Duration::from_secs(1));
            checkpoint = checkpoint.saturating_add(1);
        }
        worker
            .join()
            .map_err(|_| io::Error::other("vault maintenance worker failed"))?
    })
}

fn process_controls(
    control: &Control,
    runtime: &mut Runtime,
    broker: &mut Broker,
    devices: Option<&DeviceWorker>,
    audit: Option<&audit_worker::Worker>,
    shared_host: Option<&HostListener>,
) -> io::Result<()> {
    let handles = [
        control.stop.0.as_raw_handle(),
        control.wake.0.as_raw_handle(),
    ];
    loop {
        // SAFETY: Control owns both event handles for the entire service life.
        let result =
            unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, TICK_MS) };
        match result {
            WAIT_OBJECT_0 => return Ok(()),
            value if value == WAIT_OBJECT_0 + 1 => {
                let changes = control
                    .changes
                    .lock()
                    .map_err(|_| os_error(ERROR_GEN_FAILURE))?
                    .take();
                for change in changes {
                    broker.cancel_pending_intake(change.session);
                    if change.session.is_none()
                        && let Some(listener) = shared_host
                    {
                        listener.disconnect_clients()?;
                    }
                    runtime
                        .authority()
                        .revoke_for_lifecycle(change.session, change.reason)
                        .map_err(|_| os_error(ERROR_GEN_FAILURE))?;
                }
            }
            WAIT_TIMEOUT => {}
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            _ => return Err(os_error(ERROR_GEN_FAILURE)),
        }
        if let Some(worker) = devices {
            worker.require_running()?;
        }
        if let Some(worker) = audit {
            worker.require_running()?;
        }
        if let Some(listener) = shared_host {
            listener.require_running()?;
        }
        #[cfg(test)]
        installed::poll_office_fixture_control(runtime.authority())?;
        runtime.tick().map_err(|_| os_error(ERROR_GEN_FAILURE))?;
        broker.tick(runtime)?;
    }
}

#[derive(Clone, Copy)]
struct Change {
    session: Option<u32>,
    reason: RevokeReason,
}

struct Changes {
    queue: VecDeque<Change>,
    uncertain: bool,
}

impl Changes {
    fn new() -> Self {
        Self {
            queue: VecDeque::with_capacity(EVENT_CAPACITY),
            uncertain: false,
        }
    }

    fn push(&mut self, change: Change) {
        if self.uncertain || self.queue.len() == EVENT_CAPACITY {
            self.uncertain = true;
            return;
        }
        self.queue.push_back(change);
    }

    fn take(&mut self) -> Vec<Change> {
        if std::mem::take(&mut self.uncertain) {
            self.queue.clear();
            return vec![Change {
                session: None,
                reason: RevokeReason::LifecycleUncertain,
            }];
        }
        self.queue.drain(..).collect()
    }
}

impl Control {
    fn notify(&self, change: Change) -> io::Result<()> {
        let wake = self
            .changes
            .lock()
            .map_err(|_| os_error(ERROR_GEN_FAILURE))
            .map(|mut changes| changes.push(change))
            .and_then(|()| self.wake.set());
        if wake.is_err() && self.stop.set().is_err() {
            // An authority loop we can no longer wake must not survive.
            std::process::abort();
        }
        wake
    }
}

struct PowerNotifications(HPOWERNOTIFY);

impl PowerNotifications {
    fn register() -> io::Result<Self> {
        let parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(handle_power_notification),
            Context: null_mut(),
        };
        let mut registration = null_mut();
        // SAFETY: parameters are the input subscription descriptor. The
        // callback and its static state outlive the native registration.
        let result = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (&raw const parameters).cast_mut().cast(),
                &mut registration,
            )
        };
        if result == NO_ERROR && !registration.is_null() {
            Ok(Self(registration as HPOWERNOTIFY))
        } else {
            Err(os_error(if result == NO_ERROR {
                ERROR_GEN_FAILURE
            } else {
                result
            }))
        }
    }
}

impl Drop for PowerNotifications {
    fn drop(&mut self) {
        // SAFETY: this object owns the registration returned by Windows.
        unsafe {
            PowerUnregisterSuspendResumeNotification(self.0);
        }
    }
}

unsafe extern "system" fn handle_power_notification(
    _context: *const c_void,
    event: u32,
    _setting: *const c_void,
) -> u32 {
    if !matches!(
        event,
        PBT_APMSUSPEND | PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMECRITICAL
    ) {
        return NO_ERROR;
    }
    let Some(control) = CONTROL.get() else {
        return ERROR_SERVICE_NOT_ACTIVE;
    };
    control
        .notify(Change {
            session: None,
            reason: RevokeReason::Sleep,
        })
        .as_ref()
        .err()
        .map_or(NO_ERROR, error_code)
}

unsafe extern "system" fn handle_control(
    command: u32,
    event: u32,
    payload: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let Some(control) = CONTROL.get() else {
        return ERROR_SERVICE_NOT_ACTIVE;
    };
    let result = match command {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => control.stop.set(),
        SERVICE_CONTROL_SESSIONCHANGE => {
            let reason = match event {
                WTS_SESSION_LOCK => RevokeReason::WorkstationLocked,
                WTS_SESSION_LOGOFF | WTS_SESSION_TERMINATE => RevokeReason::Logoff,
                WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => RevokeReason::SessionDisconnected,
                _ => return NO_ERROR,
            };
            // SAFETY: for SESSIONCHANGE the SCM owns the notification
            // buffer for this callback. Copy only the documented fields.
            let change = unsafe { session_change(payload, reason) };
            control.notify(change)
        }
        SERVICE_CONTROL_INTERROGATE => return NO_ERROR,
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    };
    result.as_ref().err().map_or(NO_ERROR, error_code)
}

/// The OS must own the input notification for this synchronous callback.
unsafe fn session_change(payload: *const c_void, reason: RevokeReason) -> Change {
    let uncertain = Change {
        session: None,
        reason: RevokeReason::LifecycleUncertain,
    };
    if payload.is_null() {
        return uncertain;
    }
    // SAFETY: the SCM's documented notification starts with its size.
    let size = unsafe { payload.cast::<u32>().read_unaligned() };
    if (size as usize) < size_of::<WTSSESSION_NOTIFICATION>() {
        return uncertain;
    }
    // SAFETY: reported size covers the fixed notification structure.
    let event = unsafe { payload.cast::<WTSSESSION_NOTIFICATION>().read_unaligned() };
    Change {
        session: Some(event.dwSessionId),
        reason,
    }
}

struct Status(SERVICE_STATUS_HANDLE);

impl Status {
    fn report(&self, state: u32, error: u32) -> io::Result<()> {
        self.report_checkpoint(state, error, 1)
    }

    fn report_checkpoint(&self, state: u32, error: u32, checkpoint: u32) -> io::Result<()> {
        self.report_fields(state, error, checkpoint, 0)
    }

    fn report_fields(
        &self,
        state: u32,
        error: u32,
        checkpoint: u32,
        detail: u32,
    ) -> io::Result<()> {
        let is_pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
            } else {
                0
            },
            dwWin32ExitCode: error,
            dwServiceSpecificExitCode: detail,
            dwCheckPoint: if is_pending { checkpoint } else { 0 },
            dwWaitHint: if is_pending { PENDING_HINT_MS } else { 0 },
        };
        // SAFETY: the SCM status handle came from registration on this
        // service thread and the status stays live during the call.
        if unsafe { SetServiceStatus(self.0, &status) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

struct Signal(OwnedHandle);

impl Signal {
    fn create(manual_reset: bool) -> io::Result<Self> {
        // SAFETY: null name and security attributes create a private event.
        let raw = unsafe { CreateEventW(null(), i32::from(manual_reset), 0, null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW transferred a new handle to this process.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    fn set(&self) -> io::Result<()> {
        // SAFETY: the owned event handle is live.
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    fn wait(&self, milliseconds: u32) -> io::Result<()> {
        // SAFETY: the owned, manual-reset event remains live across the wait.
        match unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                self.0.as_raw_handle(),
                milliseconds,
            )
        } {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

fn service_name() -> Vec<u16> {
    SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn error_code(error: &io::Error) -> u32 {
    error
        .raw_os_error()
        .map_or(ERROR_GEN_FAILURE, |value| value as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_provisioning_accepts_only_bounded_collection_and_ledger_ids() {
        let parse = |arguments: &[&str]| {
            let mut buffers = vec![service_name()];
            buffers.extend(
                arguments
                    .iter()
                    .map(|text| text.encode_utf16().chain([0]).collect()),
            );
            let mut arguments: Vec<_> = buffers.iter_mut().map(Vec::as_mut_ptr).collect();
            // SAFETY: each buffer is initialized and terminated.
            unsafe { startup_maintenance(arguments.len() as u32, arguments.as_mut_ptr()) }
        };
        let id = "05050505050505050505050505050505";
        assert_eq!(
            parse(&["provision-workspace"]).unwrap(),
            Some(Maintenance::Workspace)
        );
        assert!(parse(&["provision-workspace", id]).is_err());
        assert_eq!(
            parse(&["verify-installation"]).unwrap(),
            Some(Maintenance::VerifyInstallation)
        );
        assert!(parse(&["verify-installation", id]).is_err());
        assert_eq!(
            parse(&["verify-application", id]).unwrap(),
            Some(Maintenance::VerifyApplication(ProfileId([5; 16])))
        );
        assert!(parse(&["verify-application"]).is_err());
        assert!(parse(&["verify-application", id, r"C:\Apps\other.exe"]).is_err());
        let candidate_digest = "27".repeat(32);
        assert_eq!(
            parse(&["verify-application-candidate", id, &candidate_digest]).unwrap(),
            Some(Maintenance::VerifyApplicationCandidate(
                ProfileId([5; 16]),
                [0x27; 32]
            )),
        );
        assert!(parse(&["verify-application-candidate", id]).is_err());
        assert!(parse(&["verify-application-candidate", id, &"00".repeat(32)]).is_err());
        let ticket = "06060606060606060606060606060606";
        assert_eq!(
            parse(&[
                "verify-application-review",
                id,
                &candidate_digest,
                id,
                ticket
            ])
            .unwrap(),
            Some(Maintenance::VerifyApplicationReview(
                ProfileId([5; 16]),
                [0x27; 32],
                installed::ApplicationReviewTarget {
                    vault: VaultId([5; 16]),
                    ticket: RequestId([6; 16]),
                    package_digest: None,
                },
            )),
        );
        assert_eq!(
            parse(&["decline-application-review", id, ticket]).unwrap(),
            Some(Maintenance::DeclineApplicationReview(
                VaultId([5; 16]),
                RequestId([6; 16])
            )),
        );
        assert!(parse(&["verify-application-review", id, &candidate_digest, id]).is_err());
        assert!(
            parse(&[
                "verify-application-review",
                id,
                &candidate_digest,
                id,
                ticket,
                &"00".repeat(32)
            ])
            .is_err()
        );
        assert_eq!(
            parse(&["revoke-credential", id, "06060606060606060606060606060606"]).unwrap(),
            Some(Maintenance::RevokeCredential(VaultId([5; 16]), [6; 16]))
        );
        assert!(parse(&["revoke-credential", id]).is_err());
        assert!(parse(&["revoke-credential", id, "00000000000000000000000000000000"]).is_err());
        assert_eq!(
            parse(&["verify-shared-broker-key"]).unwrap(),
            Some(Maintenance::VerifySharedBrokerKey),
        );
        assert!(parse(&["verify-shared-broker-key", id]).is_err());
        assert_eq!(
            parse(&["verify-shared-host-certificate"]).unwrap(),
            Some(Maintenance::VerifySharedHostCertificate),
        );
        assert!(parse(&["verify-shared-host-certificate", id]).is_err());
        assert!(parse(&["provision-ledger"]).is_err());
        assert_eq!(
            parse(&["provision-ledger", id]).unwrap(),
            Some(Maintenance::Ledger(VaultId([5; 16])))
        );
        assert_eq!(
            parse(&["backup-vault", id]).unwrap(),
            Some(Maintenance::Backup(VaultId([5; 16])))
        );
        assert!(parse(&["backup-vault", id, r"C:\backup"]).is_err());
        assert_eq!(
            parse(&["verify-vault-backup", id]).unwrap(),
            Some(Maintenance::VerifyBackup(VaultId([5; 16])))
        );
        assert!(parse(&["verify-vault-backup"]).is_err());
        assert!(parse(&["verify-vault-backup", id, r"C:\backup"]).is_err());
        let digest = "aa".repeat(32);
        assert_eq!(
            parse(&["verify-restored-policy", id, &digest]).unwrap(),
            Some(Maintenance::VerifyRestoredPolicy(
                VaultId([5; 16]),
                [0xaa; 32]
            ))
        );
        assert!(parse(&["verify-restored-policy", id]).is_err());
        assert!(parse(&["verify-restored-policy", id, &"00".repeat(32)]).is_err());

        assert_eq!(
            parse(&["restore-vault", id]).unwrap(),
            Some(Maintenance::Restore(VaultId([5; 16])))
        );
        assert!(parse(&["restore-vault", id, r"C:\backup"]).is_err());
        assert_eq!(
            parse(&["import-restore", id]).unwrap(),
            Some(Maintenance::ImportRestore(VaultId([5; 16])))
        );
        assert_eq!(
            parse(&["discard-restore-material", id]).unwrap(),
            Some(Maintenance::DiscardRestoreMaterial(VaultId([5; 16])))
        );
        assert_eq!(
            parse(&["export-audit", id]).unwrap(),
            Some(Maintenance::AuditExport(VaultId([5; 16])))
        );
        assert_eq!(
            parse(&["ack-audit", id]).unwrap(),
            Some(Maintenance::AuditAcknowledge(VaultId([5; 16])))
        );
        assert!(parse(&["export-audit", id, r"C:\audit"]).is_err());
        assert!(parse(&["ack-audit", id, r"C:\audit", "receipt"]).is_err());
        assert_eq!(
            parse(&["seal-audit-login", id]).unwrap(),
            Some(Maintenance::AuditSealLogin(VaultId([5; 16])))
        );
        assert_eq!(
            parse(&["deliver-audit", id]).unwrap(),
            Some(Maintenance::AuditDeliver(VaultId([5; 16])))
        );
        assert!(parse(&["deliver-audit", id, r"C:\audit"]).is_err());
        assert_eq!(
            parse(&["retire-export-receipt", id, id]).unwrap(),
            Some(Maintenance::RetireExportReceipt(
                VaultId([5; 16]),
                RequestId([5; 16])
            ))
        );
        assert!(parse(&["retire-export-receipt", id]).is_err());
        assert!(parse(&["retire-export-receipt", id, r"C:\export"]).is_err());
        assert!(
            parse(&[
                "retire-export-receipt",
                id,
                "00000000000000000000000000000000"
            ])
            .is_err()
        );
        assert!(parse(&["seal-audit-login", id, "login", "password"]).is_err());
        let collection = "06060606060606060606060606060606";
        let key = "07070707070707070707070707070707";
        assert_eq!(
            parse(&["seal-postgres-login", id, key, "read-write"]).unwrap(),
            Some(Maintenance::PostgresLogin(
                VaultId([5; 16]),
                ResourceId([7; 16]),
                LoginScope::Connector(vault_protocol::database::Access::ReadWrite)
            ))
        );
        assert_eq!(
            parse(&["seal-postgres-login", id, key, "backup"]).unwrap(),
            Some(Maintenance::PostgresLogin(
                VaultId([5; 16]),
                ResourceId([7; 16]),
                LoginScope::Backup,
            ))
        );
        assert!(parse(&["seal-postgres-login", id, key, "database-backup"]).is_err());
        assert_eq!(
            parse(&["seal-postgres-login", id, key, "restore"]).unwrap(),
            Some(Maintenance::PostgresLogin(
                VaultId([5; 16]),
                ResourceId([7; 16]),
                LoginScope::Restore
            ))
        );
        assert!(parse(&["seal-postgres-login", id, key, "reader"]).is_err());
        assert!(parse(&["seal-postgres-login", id, key, "read-write0"]).is_err());
        assert!(parse(&["seal-postgres-login", id, r"C:\vault", "read"]).is_err());
        assert!(parse(&["seal-postgres-login", id, key, "read", "extra"]).is_err());
        assert_eq!(
            parse(&["seal-sqlserver-login", id, key, "delete"]).unwrap(),
            Some(Maintenance::SqlServerLogin(
                VaultId([5; 16]),
                ResourceId([7; 16]),
                crate::databases::sql_server::LoginScope::Delete,
            ))
        );
        assert!(parse(&["seal-sqlserver-login", id, key, "write"]).is_err());
        assert_eq!(
            parse(&["provision-collection", id, collection, key]).unwrap(),
            Some(Maintenance::Collection(CollectionIdentity {
                vault: VaultId([5; 16]),
                collection: [6; 16],
                key_id: [7; 16]
            }))
        );
        assert!(parse(&["provision-ledgers", id]).is_err());
        assert!(parse(&["provision-ledger", r"C:\vault"]).is_err());
        assert!(parse(&["provision-ledger", &format!("{id}0")]).is_err());
        assert!(parse(&["provision-collection", id]).is_err());
        assert!(parse(&["provision-collection", id, collection, r"C:\vault"]).is_err());
        assert!(
            parse(&[
                "provision-collection",
                id,
                collection,
                "00000000000000000000000000000000"
            ])
            .is_err()
        );
    }

    #[test]
    fn manual_reset_stop_event_keeps_waking_service_waiters() {
        let stop = Signal::create(true).unwrap();
        assert_eq!(stop.wait(0).unwrap_err().kind(), io::ErrorKind::TimedOut);
        stop.set().unwrap();
        stop.wait(0).unwrap();
        stop.wait(0).unwrap();
    }

    #[test]
    fn lifecycle_overflow_requires_global_revocation() {
        let mut changes = Changes::new();
        for id in 0..=EVENT_CAPACITY as u32 {
            changes.push(Change {
                session: Some(id),
                reason: RevokeReason::Logoff,
            });
        }
        let applied = changes.take();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].session, None);
        assert_eq!(applied[0].reason, RevokeReason::LifecycleUncertain);
        assert!(changes.take().is_empty());
    }

    #[test]
    fn lifecycle_registers_native_suspend_notifications() {
        let _subscription = PowerNotifications::register().unwrap();
    }

    #[test]
    fn session_notification_copies_session_id_and_fails_closed_when_missing() {
        let native = WTSSESSION_NOTIFICATION {
            cbSize: size_of::<WTSSESSION_NOTIFICATION>() as u32,
            dwSessionId: 42,
        };
        // SAFETY: the stack contains a live native notification.
        let valid = unsafe {
            session_change(
                (&native as *const WTSSESSION_NOTIFICATION).cast(),
                RevokeReason::Logoff,
            )
        };
        assert_eq!(valid.session, Some(42));
        assert_eq!(valid.reason, RevokeReason::Logoff);
        // SAFETY: null is an explicitly handled missing notification.
        let missing = unsafe { session_change(null(), RevokeReason::Logoff) };
        assert_eq!(missing.session, None);
        assert_eq!(missing.reason, RevokeReason::LifecycleUncertain);
    }
}
