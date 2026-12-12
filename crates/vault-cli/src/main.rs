//! Command-line access to the installed Mexasafe service.

use std::{ffi::OsStr, path::PathBuf, process::ExitCode};

use vault_cli::{
    cancel_open, folder_resource_ids, identifier,
    migration_link::{self, Shortcut},
    request_database_open, request_folder, request_metadata, request_metadata_resources,
    request_open_last_save, request_open_state, request_profiles, request_service_status,
    submit_application, submit_host_snapshot, submit_shared_view, submit_workspace_handoff,
};
use vault_protocol::{
    ProfileId, RequestId, ResourceId, SessionId, VaultId, VersionId,
    broker::{
        Mode, OpenCancellation, OpenReceipt, OpenState, delete,
        export::{Request as ExportRequest, Start as ExportStart, destination_name},
        import::{Kind, valid_source_path},
        profiles, resources, restore as restore_protocol,
        share::{Invitation, Request as ShareRequest},
    },
    database::Access,
};

const USAGE: &str = "Usage: vault-cli open <vault-id> <resource-id> [--edit] [--profile <profile-id>]\n\
    vault-cli service-status\n\
    vault-cli unlock-folder <vault-id> <collection-id>\n\
    vault-cli protected-share-source <request-id> <session-id> <relative-path>\n\
    vault-cli protected-file-history <request-id> <session-id> <relative-path> [before-revision]\n\
    vault-cli restore-protected-file <request-id> <session-id> <relative-path> <current-revision> <retained-revision>\n\
    vault-cli restore-protected-file-status <request-id> <session-id> <restore-ticket>\n\
    vault-cli open-shared <vault-id> <resource-id> --profile <profile-id> [--edit]\n\
    vault-cli host-file <vault-id> <resource-id> [--edit]\n\
    vault-cli open-status <request-id> <session-id>\n\
    vault-cli open-last-save <request-id> <session-id>\n\
    vault-cli open-cancel <request-id> <session-id>\n\
    vault-cli handoff <source-request-id> <source-session-id> <recipient-profile-id> <view|edit>\n\
    vault-cli applications <vault-id> <resource-id> [--after <profile-id>]\n\
    vault-cli metadata-open <vault-id> <resource-id> --profile <profile-id>\n\
    vault-cli folder-open <vault-id> --profile <profile-id> <resource-id> <resource-id> [...]\n\
    vault-cli metadata-resources <vault-id> [--after <resource-id>]\n\
    vault-cli export <vault-id> <resource-id> <version-id> <destination>\n\
    vault-cli export-status <ticket> [--vault <vault-id>]\n\
    vault-cli restore-file <vault-id> <resource-id> <retained-version-id> <current-version-id>\n\
    vault-cli restore-deleted-file <vault-id> <resource-id> <retained-version-id> <last-removed-version-id>\n\
    vault-cli restore-file-status <ticket> [--vault <vault-id>]\n\
    vault-cli delete-file <vault-id> <resource-id> <current-version-id>\n\
    vault-cli delete-file-status <ticket> [--vault <vault-id>]\n\
    vault-cli associate <vault-id> <device-instance-id>\n\
    vault-cli associate-assisted <vault-id> <device-instance-id>\n\
    vault-cli enroll <vault-id>\n\
    vault-cli share <vault-id> <resource-id> <recipient-principal-id> [--edit]\n\
    vault-cli share-remove <vault-id> <resource-id> <recipient-principal-id> [--edit]\n\
    vault-cli host-share-remove <vault-id> <resource-id> <recipient-principal-id>\n\
    vault-cli host-share-reinstate <vault-id> <resource-id> <recipient-principal-id>\n\
    vault-cli share-accept <ticket>\n\
    vault-cli share-status <ticket>\n\
    vault-cli recover <vault-id> <lost-record-id> <package-file> --confirm-revoke\n\
    vault-cli recover-status <vault-id> <lost-record-id>\n\
    vault-cli import-first <vault-id> <collection-id> <source-file> <package-file>\n\
    vault-cli import-first-status <vault-id> <collection-id>\n\
    vault-cli inventory-folder <source-folder> [--permissions]\n\
    vault-cli migrate-folder <vault-id> <collection-id> <source-folder> <package-file> [--shortcut <shortcut-path> [--profile <profile-id>] [--anchor <mapped-file-id>]]\n\
    vault-cli migrate-folder-status <vault-id> <collection-id>\n\
    vault-cli migrate-folder-shortcut <vault-id> <collection-id> <shortcut-path> [--profile <profile-id>] [--anchor <mapped-file-id>]\n\
    vault-cli database-open <vault-id> <resource-id> [--write-only|--read-write]\n\
    vault-cli folder-setup <vault-id> <collection-id> <package-file>\n\
    vault-cli folder-setup-status <vault-id> <collection-id>\n\
    vault-cli sqlite-setup <vault-id> <collection-id> <package-file>\n\
    vault-cli sqlite-setup-status <vault-id> <collection-id>\n\
    vault-cli postgres-setup <vault-id> <collection-id> <package-file>\n\
    vault-cli postgres-setup-status <vault-id> <collection-id>\n\
    vault-cli sqlserver-setup <vault-id> <collection-id> <package-file>\n\
    vault-cli sqlserver-setup-status <vault-id> <collection-id>\n\
    Recovery and collection setup commands read the separate 32-byte binary unlock key from redirected input.\n\
    Vault, resource, and profile IDs are 32 hexadecimal digits. Open defaults to viewing.\n\
    Use applications to find approved profiles. Open can select a sole eligible profile.";

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Help,
    ServiceStatus,
    UnlockFolder {
        vault: VaultId,
        collection: [u8; 16],
    },
    Applications(profiles::Request),
    MetadataResources(resources::Request),
    MetadataOpen {
        vault: VaultId,
        resource: ResourceId,
        profile: ProfileId,
    },
    FolderOpen {
        vault: VaultId,
        profile: ProfileId,
        resources: Vec<[u8; 16]>,
    },
    Open {
        vault: VaultId,
        resource: ResourceId,
        mode: Mode,
        profile: Option<ProfileId>,
    },
    OpenStatus(OpenReceipt),
    OpenLastSave(OpenReceipt),
    WorkspaceHandoff {
        source: OpenReceipt,
        recipient: ProfileId,
        mode: Mode,
    },
    SharedView {
        vault: VaultId,
        resource: ResourceId,
        profile: ProfileId,
        mode: Mode,
    },
    HostSnapshot {
        vault: VaultId,
        resource: ResourceId,
        mode: Mode,
    },
    OpenCancel(OpenReceipt),
    Export {
        vault: VaultId,
        resource: ResourceId,
        version: VersionId,
        destination: String,
    },
    ExportStatus {
        ticket: RequestId,
        vault: Option<VaultId>,
    },
    DatabaseOpen {
        vault: VaultId,
        resource: ResourceId,
        access: Access,
    },
    Associate {
        vault: VaultId,
        instance: String,
        assisted: bool,
    },
    Enroll(VaultId),
    Share(ShareRequest),
    Restore(restore_protocol::Request),
    ProtectedHistory(protected_history::Request),
    ProtectedShareSource(protected_share_source::Lookup),
    Delete(delete::Request),
    InventoryFolder {
        path: String,
        permissions: bool,
    },
    Recover {
        vault: VaultId,
        lost: [u8; 16],
        package: PathBuf,
    },
    RecoverStatus {
        vault: VaultId,
        lost: [u8; 16],
    },
    Import {
        kind: Kind,
        vault: VaultId,
        collection: [u8; 16],
        source: String,
        package: PathBuf,
        shortcut: Option<Shortcut>,
    },
    ImportStatus {
        kind: Kind,
        vault: VaultId,
        collection: [u8; 16],
    },
    MigrationShortcut {
        vault: VaultId,
        collection: [u8; 16],
        shortcut: Shortcut,
    },
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1).collect::<Vec<_>>().as_slice()) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::ServiceStatus) => match request_service_status() {
            Ok(()) => {
                println!("The verified Mexasafe service is responding for this Windows account.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Applications(request)) => match request_profiles(request) {
            Ok(page) => {
                if page.entries.is_empty() {
                    println!(
                        "{}",
                        if request.after.is_some() {
                            "No more approved applications."
                        } else {
                            "No approved application is available for this resource."
                        }
                    );
                }
                for entry in &page.entries {
                    let mode = if entry.edit_granted {
                        "View and edit"
                    } else {
                        "View"
                    };
                    println!(
                        "{:032x}\t{mode}\t{}",
                        u128::from_be_bytes(entry.profile.0),
                        entry.label
                    );
                }
                if page.more
                    && let Some(last) = page.entries.last()
                {
                    println!(
                        "Continue with --after {:032x}.",
                        u128::from_be_bytes(last.profile.0)
                    );
                }
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::MetadataResources(request)) => match request_metadata_resources(request) {
            Ok(page) => {
                if page.entries.is_empty() {
                    println!("No metadata resources on this page.");
                }
                for entry in &page.entries {
                    println!("{:032x}", u128::from_be_bytes(entry.resource.0));
                }
                if page.more
                    && let Some(last) = page.entries.last()
                {
                    println!(
                        "Continue with --after {:032x}.",
                        u128::from_be_bytes(last.resource.0)
                    );
                }
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::UnlockFolder { vault, collection }) => {
            match vault_cli::unlock_protected_folder(vault, collection) {
                Ok(receipt) => {
                    println!(
                        "The service accepted the protected folder request.\nCheck progress with vault-cli open-status {:032x} {:032x}.",
                        u128::from_be_bytes(receipt.request.0),
                        u128::from_be_bytes(receipt.session.0),
                    );
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("{reason}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::Open {
            vault,
            resource,
            mode,
            profile,
        }) => report_open_receipt(open_application(vault, resource, mode, profile)),
        Ok(Command::SharedView {
            vault,
            resource,
            profile,
            mode,
        }) => report_open_receipt(submit_shared_view(vault, resource, profile, mode)),
        Ok(Command::HostSnapshot {
            vault,
            resource,
            mode,
        }) => report_open_receipt(submit_host_snapshot(vault, resource, mode)),
        Ok(Command::WorkspaceHandoff {
            source,
            recipient,
            mode,
        }) => report_open_receipt(submit_workspace_handoff(source, recipient, mode)),
        Ok(Command::OpenLastSave(receipt)) => match request_open_last_save(receipt) {
            Ok(Some(version)) => {
                println!(
                    "Last confirmed save {:032x}",
                    u128::from_be_bytes(version.0)
                );
                ExitCode::SUCCESS
            }
            Ok(None) => {
                println!("No retained save confirmation for this open.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::OpenStatus(receipt)) => match request_open_state(receipt) {
            Ok(state) => {
                let message = match state {
                    OpenState::CheckingDirectory => "Checking directory access.",
                    OpenState::Pending => "Waiting for approval and the protected connection.",
                    OpenState::ConnectingApplication => {
                        "Waiting for the approved app to establish a protected connection."
                    }
                    OpenState::WorkspaceStorageFull => {
                        "There is not enough disk space for this protected workspace."
                    }
                    OpenState::KeyRemoved => {
                        "Security key removed. Reconnect and verify to request access again."
                    }
                    OpenState::KeyRemovedWithUnsavedChanges => {
                        "Security key removed. Unsaved changes were discarded. Reconnect and verify to open the saved version."
                    }
                    OpenState::ShareAccessRevoked => "The vault owner revoked access to this file.",
                    OpenState::ShareAccessRevokedWithUnsavedChanges => {
                        "The vault owner revoked file access. Unsaved changes were discarded."
                    }
                    OpenState::CheckpointUnavailable => {
                        "No protected checkpoint is available for the current saved version."
                    }
                    OpenState::KeyMonitoringNeeded => {
                        "Associate the connected security key, then retry."
                    }
                    OpenState::HandoffSourceUnavailable => {
                        "The source session or version is no longer available for the handoff."
                    }
                    OpenState::WorkspaceUnavailable => {
                        "A protected workspace is unavailable. Try opening again shortly."
                    }
                    OpenState::ApplicationLaunchFailed => {
                        "The approved app could not start in a protected session."
                    }
                    OpenState::ApplicationModuleUnavailable => {
                        "The service could not verify a required app component."
                    }
                    OpenState::ApplicationDidNotConnect => {
                        "The approved app did not establish a protected connection."
                    }
                    OpenState::Active => "Protected session active.",
                    OpenState::Revoking => "Access ended. The service is cleaning up the session.",
                    OpenState::Ended => "The request ended.",
                    OpenState::ApprovalCanceled => "Folder approval was canceled.",
                    OpenState::ApprovalExpired => "Folder approval timed out.",
                    OpenState::VersionChanged => {
                        "The selected file version changed. Choose it again to request access."
                    }
                    OpenState::DeliveringDocument => "Preparing the approved file for delivery.",
                    OpenState::DeliveryTimedOut => "Delivery of the approved file timed out.",
                    OpenState::ApplicationChangeRequested => {
                        "The approval ended. Choose another approved app and request access again."
                    }
                    OpenState::FolderImportRequested => {
                        "Choose files in the Mexasafe desktop to continue importing."
                    }
                    OpenState::FolderAppReviewRequested => {
                        "Continue the app review request in the Mexasafe desktop."
                    }
                    OpenState::FolderManagementRequested => {
                        "Continue in Manage vault in the Mexasafe desktop."
                    }
                    OpenState::DeliveryOverProfileLimit => {
                        "This file exceeds the size limit for this open."
                    }
                    OpenState::SaveBlockedByProtection => {
                        "Endpoint protection blocked this save before publication. Diagnostic ID MEX-SAVE-01."
                    }
                    OpenState::SaveUnconfirmed => {
                        "Save outcome unconfirmed. Reopen the file to check the vault version."
                    }
                    OpenState::UnsavedChangesDiscarded => {
                        "The protected session ended and discarded changes that had not been saved."
                    }
                    OpenState::SaveBusy => {
                        "The vault is busy. Try saving again from the protected app."
                    }
                    OpenState::Reverifying => {
                        "Verify with your security key to keep this file open."
                    }
                    OpenState::ReverificationEnded => {
                        "Verification ended and access was revoked. Reopen the file to verify again."
                    }
                    OpenState::SavePaused => {
                        "Save paused because storage is full or has reached its limit. The last saved version is available."
                    }
                    OpenState::SharedHostUnavailable => {
                        "The main PC could no longer confirm shared access. The session ended."
                    }
                    OpenState::IntegrityFailed => {
                        "The file integrity check failed. The session ended."
                    }
                };
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::OpenCancel(receipt)) => match cancel_open(receipt) {
            Ok(OpenCancellation::Canceled) => {
                println!("The request was canceled.");
                ExitCode::SUCCESS
            }
            Ok(OpenCancellation::NoLongerPending) => {
                println!("The request is no longer pending. Check its status.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::MetadataOpen {
            vault,
            resource,
            profile,
        }) => match request_metadata(vault, resource, profile) {
            Ok(()) => {
                println!("The service accepted the metadata-only request for approval.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::FolderOpen {
            vault,
            profile,
            resources,
        }) => match request_folder(vault, profile, &resources) {
            Ok(()) => {
                println!("The service accepted the folder metadata request for approval.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Export {
            vault,
            resource,
            version,
            destination,
        }) => export::run(ExportRequest::Start(ExportStart {
            vault,
            resource,
            version,
            destination: &destination,
        })),
        Ok(Command::ExportStatus { ticket, vault }) => export::run(match vault {
            Some(vault) => ExportRequest::VaultStatus { vault, ticket },
            None => ExportRequest::Status(ticket),
        }),
        Ok(Command::Restore(request)) => restore::run(request),
        Ok(Command::ProtectedHistory(request)) => protected_history::run(request),
        Ok(Command::ProtectedShareSource(lookup)) => protected_share_source::run(lookup),
        Ok(Command::Delete(request)) => restore::run_delete(request),
        Ok(Command::DatabaseOpen {
            vault,
            resource,
            access,
        }) => match request_database_open(vault, resource, access) {
            Ok(()) => {
                println!("The service queued the connector for hardware approval.");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Associate {
            vault,
            instance,
            assisted,
        }) => match associate(vault, &instance, assisted) {
            Ok(()) => {
                println!(
                    "Security key associated. Leave it connected and request a protected open."
                );
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Enroll(vault)) => match enroll(vault) {
            Ok(record) => {
                println!(
                    "Security key enrolled. Credential record {:032x}.",
                    u128::from_be_bytes(record)
                );
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Share(request)) => match sharing::run(request) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::InventoryFolder { path, permissions }) => {
            match inventory::inspect(&path, permissions) {
                Ok((summary, report)) => {
                    println!("{}", inventory::display(summary));
                    if let Some(report) = report {
                        print!("{report}");
                    }
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("{reason}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::Recover {
            vault,
            lost,
            package,
        }) => match recovery::run(vault, lost, &package) {
            Ok(()) => {
                println!("The replacement key was committed by the service.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::RecoverStatus { vault, lost }) => match recovery::inspect(vault, lost) {
            Ok(state) => {
                println!("{state}");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Import {
            kind,
            vault,
            collection,
            source,
            package,
            shortcut,
        }) => match collection_setup::run(kind, vault, collection, &source, &package) {
            Ok(receipt) => {
                match kind {
                    Kind::Document => println!(
                        "First document committed. Version {:032x}.",
                        u128::from_be_bytes(receipt)
                    ),
                    Kind::Sqlite => println!(
                        "SQLite database initialized. Version {:032x}.",
                        u128::from_be_bytes(receipt)
                    ),
                    Kind::SqlServer => println!(
                        "SQL Server collection key initialized. Receipt {:032x}.",
                        u128::from_be_bytes(receipt)
                    ),
                    Kind::Postgres => println!(
                        "PostgreSQL collection key initialized. Receipt {:032x}.",
                        u128::from_be_bytes(receipt)
                    ),
                    Kind::Folder => println!(
                        "Encrypted folder published. Initial root revision {:032x}. Originals remain outside protection.",
                        u128::from_be_bytes(receipt)
                    ),
                    Kind::DedicatedRoot => println!(
                        "Mexasafe folder created. Initial root revision {:032x}.",
                        u128::from_be_bytes(receipt)
                    ),
                }
                if let Some(shortcut) = shortcut {
                    match migration_link::write_published(vault, collection, &shortcut) {
                        Ok(()) => println!("Protected folder shortcut created."),
                        Err(reason) => {
                            eprintln!(
                                "{reason} Run migrate-folder-shortcut to retry the shortcut."
                            );
                            return ExitCode::from(3);
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::ImportStatus {
            kind,
            vault,
            collection,
        }) => match collection_setup::inspect(kind, vault, collection) {
            Ok(status) => {
                println!("{status}");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::MigrationShortcut {
            vault,
            collection,
            shortcut,
        }) => match migration_link::publish(vault, collection, &shortcut) {
            Ok(()) => {
                println!("Protected folder shortcut created. Originals remain outside protection.");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        },
        Err(reason) => {
            eprintln!("{reason}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn parse<T: AsRef<OsStr>>(arguments: &[T]) -> Result<Command, &'static str> {
    let is = |argument: &T, expected: &str| argument.as_ref() == expected;
    let shared_mode = |flags: &[T]| match flags {
        [] => Ok(Mode::View),
        [flag] if is(flag, "--edit") => Ok(Mode::Edit),
        _ => Err("Use --edit to request shared editing."),
    };
    if let [command, vault, resource, flags @ ..] = arguments
        && is(command, "host-file")
    {
        let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
        return Ok(Command::HostSnapshot {
            vault,
            resource,
            mode: shared_mode(flags)?,
        });
    }
    if let [command, vault, resource, flag, profile, flags @ ..] = arguments
        && is(command, "open-shared")
        && is(flag, "--profile")
    {
        let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
        return Ok(Command::SharedView {
            vault,
            resource,
            profile: parse_profile(profile.as_ref())?,
            mode: shared_mode(flags)?,
        });
    }
    if let [command, vault, instance] = arguments
        && (is(command, "associate") || is(command, "associate-assisted"))
    {
        let instance = instance
            .as_ref()
            .to_str()
            .ok_or("Invalid device instance ID.")?;
        if !vault_protocol::broker::valid_instance_id(instance) {
            return Err("Invalid device instance ID.");
        }
        return Ok(Command::Associate {
            vault: VaultId(identifier(vault.as_ref()).ok_or("Invalid vault ID.")?),
            instance: instance.to_owned(),
            assisted: is(command, "associate-assisted"),
        });
    }
    let (vault, resource, mode, profile) = match arguments {
        [] => return Ok(Command::Help),
        [help] if is(help, "--help") || is(help, "-h") => return Ok(Command::Help),
        [command] if is(command, "service-status") => return Ok(Command::ServiceStatus),
        [open, help] if is(open, "open") && (is(help, "--help") || is(help, "-h")) => {
            return Ok(Command::Help);
        }
        [command, help]
            if (is(command, "service-status")
                || is(command, "associate")
                || is(command, "associate-assisted")
                || is(command, "enroll")
                || is(command, "share")
                || is(command, "share-remove")
                || is(command, "host-share-remove")
                || is(command, "host-share-reinstate")
                || is(command, "share-accept")
                || is(command, "share-status")
                || is(command, "export")
                || is(command, "export-status")
                || is(command, "recover")
                || is(command, "import-first")
                || is(command, "import-first-status")
                || is(command, "migrate-folder")
                || is(command, "migrate-folder-status")
                || is(command, "migrate-folder-shortcut")
                || is(command, "sqlite-open")
                || is(command, "database-open")
                || is(command, "folder-setup")
                || is(command, "folder-setup-status")
                || is(command, "sqlite-setup")
                || is(command, "sqlite-setup-status")
                || is(command, "postgres-setup")
                || is(command, "postgres-setup-status")
                || is(command, "sqlserver-setup")
                || is(command, "sqlserver-setup-status")
                || is(command, "inventory-folder")
                || is(command, "recover-status")
                || is(command, "metadata-open")
                || is(command, "folder-open")
                || is(command, "unlock-folder")
                || is(command, "protected-file-history")
                || is(command, "protected-share-source")
                || is(command, "restore-protected-file")
                || is(command, "restore-protected-file-status")
                || is(command, "open-status")
                || is(command, "open-last-save")
                || is(command, "handoff")
                || is(command, "open-cancel")
                || is(command, "open-shared")
                || is(command, "host-file")
                || is(command, "metadata-resources")
                || is(command, "applications"))
                && (is(help, "--help") || is(help, "-h")) =>
        {
            return Ok(Command::Help);
        }
        [command, args @ ..]
            if is(command, "protected-file-history")
                || is(command, "restore-protected-file")
                || is(command, "restore-protected-file-status") =>
        {
            return protected_history::parse(command.as_ref(), args).map(Command::ProtectedHistory);
        }
        [command, args @ ..] if is(command, "protected-share-source") => {
            return protected_share_source::parse(args).map(Command::ProtectedShareSource);
        }
        [command, vault, collection] if is(command, "unlock-folder") => {
            let vault = identifier(vault.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid vault ID.")?;
            let collection = identifier(collection.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid collection ID.")?;
            return Ok(Command::UnlockFolder {
                vault: VaultId(vault),
                collection,
            });
        }
        [command, request, session, recipient, mode] if is(command, "handoff") => {
            let parse_id =
                |value: &OsStr, error| identifier(value).filter(|id| *id != [0; 16]).ok_or(error);
            let source = OpenReceipt {
                request: RequestId(parse_id(request.as_ref(), "Invalid source request ID.")?),
                session: SessionId(parse_id(session.as_ref(), "Invalid source session ID.")?),
            };
            let recipient = ProfileId(parse_id(
                recipient.as_ref(),
                "Invalid recipient profile ID.",
            )?);
            let mode = if is(mode, "view") {
                Mode::View
            } else if is(mode, "edit") {
                Mode::Edit
            } else {
                return Err("Handoff mode must be view or edit.");
            };
            return Ok(Command::WorkspaceHandoff {
                source,
                recipient,
                mode,
            });
        }
        [command, request, session]
            if is(command, "open-status")
                || is(command, "open-last-save")
                || is(command, "open-cancel") =>
        {
            let receipt = OpenReceipt {
                request: RequestId(
                    identifier(request.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid open request ID.")?,
                ),
                session: SessionId(
                    identifier(session.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid open session ID.")?,
                ),
            };
            return Ok(if is(command, "open-status") {
                Command::OpenStatus(receipt)
            } else if is(command, "open-last-save") {
                Command::OpenLastSave(receipt)
            } else {
                Command::OpenCancel(receipt)
            });
        }
        [command, vault, flags @ ..] if is(command, "metadata-resources") => {
            let vault = VaultId(
                identifier(vault.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or("Invalid vault ID.")?,
            );
            let after = match flags {
                [] => None,
                [flag, resource] if is(flag, "--after") => Some(ResourceId(
                    identifier(resource.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid resource ID.")?,
                )),
                _ => return Err("Invalid command or arguments."),
            };
            return Ok(Command::MetadataResources(resources::Request {
                vault,
                after,
            }));
        }
        [command, vault, resource, flag, profile]
            if is(command, "metadata-open") && is(flag, "--profile") =>
        {
            let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
            return Ok(Command::MetadataOpen {
                vault,
                resource,
                profile: parse_profile(profile.as_ref())?,
            });
        }
        [command, vault, flag, profile, raw @ ..]
            if is(command, "folder-open") && is(flag, "--profile") =>
        {
            let vault = VaultId(
                identifier(vault.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or("Invalid vault ID.")?,
            );
            return Ok(Command::FolderOpen {
                vault,
                profile: parse_profile(profile.as_ref())?,
                resources: folder_resource_ids(raw)?,
            });
        }
        [command, vault, resource, flags @ ..] if is(command, "applications") => {
            let after = match flags {
                [] => None,
                [flag, profile] if is(flag, "--after") => Some(parse_profile(profile.as_ref())?),
                _ => return Err("Invalid command or arguments."),
            };
            let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
            return Ok(Command::Applications(profiles::Request {
                vault,
                resource,
                after,
            }));
        }
        [command, vault, resource, recipient, options @ ..]
            if ((is(command, "share") || is(command, "share-remove"))
                && (options.is_empty() || matches!(options, [flag] if is(flag, "--edit"))))
                || ((is(command, "host-share-remove") || is(command, "host-share-reinstate"))
                    && options.is_empty()) =>
        {
            let required = |id: &T, message| {
                identifier(id.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or(message)
            };
            let scope = Invitation {
                vault: VaultId(required(vault, "Invalid vault ID.")?),
                resource: ResourceId(required(resource, "Invalid resource ID.")?),
                recipient: required(recipient, "Invalid recipient principal ID.")?,
                mode: if options.is_empty() {
                    Mode::View
                } else {
                    Mode::Edit
                },
            };
            return Ok(Command::Share(if is(command, "share-remove") {
                ShareRequest::Remove(scope)
            } else if is(command, "host-share-remove") {
                ShareRequest::RemoveHosted(scope)
            } else if is(command, "host-share-reinstate") {
                ShareRequest::ReinstateHosted(scope)
            } else {
                ShareRequest::Start(scope)
            }));
        }
        [command, ticket] if is(command, "share-accept") || is(command, "share-status") => {
            let ticket = RequestId(
                identifier(ticket.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or("Invalid sharing ticket.")?,
            );
            return Ok(Command::Share(if is(command, "share-accept") {
                ShareRequest::Join(ticket)
            } else {
                ShareRequest::Status(ticket)
            }));
        }
        [command, vault, resource, version, destination] if is(command, "export") => {
            let required = |value: &T, error| {
                identifier(value.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or(error)
            };
            let destination = destination
                .as_ref()
                .to_str()
                .filter(|path| destination_name(path).is_some())
                .ok_or("Select a destination file using its absolute local drive path.")?;
            return Ok(Command::Export {
                vault: VaultId(required(vault, "Invalid vault ID.")?),
                resource: ResourceId(required(resource, "Invalid resource ID.")?),
                version: VersionId(required(version, "Invalid version ID.")?),
                destination: destination.to_owned(),
            });
        }
        [command, ticket, options @ ..] if is(command, "export-status") => {
            let ticket = identifier(ticket.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid export ticket.")?;
            let vault = match options {
                [] => None,
                [flag, value] if is(flag, "--vault") => Some(VaultId(
                    identifier(value.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid vault ID.")?,
                )),
                _ => return Err("Specify the vault with --vault <vault-id>."),
            };
            return Ok(Command::ExportStatus {
                ticket: RequestId(ticket),
                vault,
            });
        }
        [command, vault] if is(command, "enroll") => {
            let id = identifier(vault.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid vault ID.")?;
            return Ok(Command::Enroll(VaultId(id)));
        }
        [command, vault, resource, retained, base]
            if is(command, "restore-file") || is(command, "restore-deleted-file") =>
        {
            let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
            let version = |value: &T| {
                identifier(value.as_ref())
                    .filter(|id| *id != [0; 16])
                    .map(VersionId)
                    .ok_or("Invalid version ID.")
            };
            let retained = version(retained)?;
            let base = version(base)?;
            if is(command, "restore-deleted-file") {
                return Ok(Command::Restore(restore_protocol::Request::StartDeleted(
                    restore_protocol::DeletedStart {
                        vault,
                        resource,
                        retained,
                        removed: base,
                    },
                )));
            }
            if retained == base {
                return Err("Choose an earlier version distinct from the current version.");
            }
            return Ok(Command::Restore(restore_protocol::Request::Start(
                restore_protocol::Start {
                    vault,
                    resource,
                    retained,
                    current: base,
                },
            )));
        }
        [command, ticket, options @ ..]
            if is(command, "restore-file-status") || is(command, "delete-file-status") =>
        {
            let ticket = identifier(ticket.as_ref())
                .filter(|id| *id != [0; 16])
                .map(RequestId)
                .ok_or("Invalid file operation ticket.")?;
            let vault = match options {
                [] => None,
                [flag, vault] if is(flag, "--vault") => Some(VaultId(
                    identifier(vault.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid vault ID.")?,
                )),
                _ => return Err("Specify the vault with --vault <vault-id>."),
            };
            return Ok(if is(command, "restore-file-status") {
                Command::Restore(
                    vault.map_or(restore_protocol::Request::Status(ticket), |vault| {
                        restore_protocol::Request::VaultStatus { vault, ticket }
                    }),
                )
            } else {
                Command::Delete(vault.map_or(delete::Request::Status(ticket), |vault| {
                    delete::Request::VaultStatus { vault, ticket }
                }))
            });
        }
        [command, vault, resource, current] if is(command, "delete-file") => {
            let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
            let current = identifier(current.as_ref())
                .filter(|id| *id != [0; 16])
                .map(VersionId)
                .ok_or("Invalid current version ID.")?;
            return Ok(Command::Delete(delete::Request::Start(delete::Start {
                vault,
                resource,
                current,
            })));
        }
        [command, source, options @ ..]
            if is(command, "inventory-folder")
                && (options.is_empty()
                    || matches!(options, [flag] if is(flag, "--permissions"))) =>
        {
            let source = source
                .as_ref()
                .to_str()
                .filter(|source| valid_source_path(source))
                .ok_or("Select a source folder using its absolute local drive path.")?;
            return Ok(Command::InventoryFolder {
                path: source.into(),
                permissions: !options.is_empty(),
            });
        }
        [command, vault, lost] if is(command, "recover-status") => {
            let (vault, lost) = recovery_scope(vault.as_ref(), lost.as_ref())?;
            return Ok(Command::RecoverStatus { vault, lost });
        }
        [command, vault, resource, options @ ..]
            if is(command, "database-open") || is(command, "sqlite-open") =>
        {
            let vault = identifier(vault.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid vault ID.")?;
            let resource = identifier(resource.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid database resource ID.")?;
            let access = match options {
                [] => Access::Read,
                [flag] if is(flag, "--write-only") => Access::Write,
                [flag] if is(flag, "--read-write") => Access::ReadWrite,
                _ => return Err("Choose one supported database access mode."),
            };
            return Ok(Command::DatabaseOpen {
                vault: VaultId(vault),
                resource: ResourceId(resource),
                access,
            });
        }
        [command, vault, collection, path, flags @ ..]
            if is(command, "migrate-folder-shortcut") =>
        {
            let (vault, collection) = import_scope(vault.as_ref(), collection.as_ref())?;
            return Ok(Command::MigrationShortcut {
                vault,
                collection,
                shortcut: parse_shortcut(path.as_ref(), flags)?,
            });
        }
        [command, vault, collection, package]
            if is(command, "folder-setup")
                || is(command, "sqlite-setup")
                || is(command, "postgres-setup")
                || is(command, "sqlserver-setup") =>
        {
            let (vault, collection) = import_scope(vault.as_ref(), collection.as_ref())?;
            if package.as_ref().is_empty() {
                return Err("The offline package path is required.");
            }
            return Ok(Command::Import {
                kind: if is(command, "postgres-setup") {
                    Kind::Postgres
                } else if is(command, "sqlserver-setup") {
                    Kind::SqlServer
                } else if is(command, "folder-setup") {
                    Kind::DedicatedRoot
                } else {
                    Kind::Sqlite
                },
                vault,
                collection,
                source: String::new(),
                package: PathBuf::from(package.as_ref()),
                shortcut: None,
            });
        }
        [command, vault, collection, source, package, flags @ ..]
            if is(command, "import-first") || is(command, "migrate-folder") =>
        {
            let kind = if is(command, "migrate-folder") {
                Kind::Folder
            } else {
                Kind::Document
            };
            let (vault, collection) = import_scope(vault.as_ref(), collection.as_ref())?;
            let source = source
                .as_ref()
                .to_str()
                .filter(|source| valid_source_path(source))
                .ok_or(if kind == Kind::Folder {
                    "Select a source folder using its absolute local drive path."
                } else {
                    "Select a source file using its absolute local drive path."
                })?;
            if package.as_ref().is_empty() {
                return Err("The offline package path is required.");
            }
            let shortcut = match flags {
                [] => None,
                [flag, path, options @ ..] if kind == Kind::Folder && is(flag, "--shortcut") => {
                    Some(parse_shortcut(path.as_ref(), options)?)
                }
                _ => {
                    return Err(
                        "Use --shortcut with folder migration and supply one shortcut path.",
                    );
                }
            };
            return Ok(Command::Import {
                kind,
                vault,
                collection,
                source: source.into(),
                package: PathBuf::from(package.as_ref()),
                shortcut,
            });
        }
        [command, vault, collection]
            if is(command, "import-first-status")
                || is(command, "folder-setup-status")
                || is(command, "migrate-folder-status")
                || is(command, "sqlite-setup-status")
                || is(command, "postgres-setup-status")
                || is(command, "sqlserver-setup-status") =>
        {
            let (vault, collection) = import_scope(vault.as_ref(), collection.as_ref())?;
            let kind = if is(command, "postgres-setup-status") {
                Kind::Postgres
            } else if is(command, "sqlserver-setup-status") {
                Kind::SqlServer
            } else if is(command, "folder-setup-status") {
                Kind::DedicatedRoot
            } else if is(command, "sqlite-setup-status") {
                Kind::Sqlite
            } else if is(command, "migrate-folder-status") {
                Kind::Folder
            } else {
                Kind::Document
            };
            return Ok(Command::ImportStatus {
                kind,
                vault,
                collection,
            });
        }
        [command, vault, lost, package, confirmation]
            if is(command, "recover") && is(confirmation, "--confirm-revoke") =>
        {
            let (vault, lost) = recovery_scope(vault.as_ref(), lost.as_ref())?;
            if package.as_ref().is_empty() {
                return Err("The offline package path is required.");
            }
            return Ok(Command::Recover {
                vault,
                lost,
                package: PathBuf::from(package.as_ref()),
            });
        }
        [open, vault, resource, flags @ ..] if is(open, "open") => {
            let (mode, profile) = match flags {
                [] => (Mode::View, None),
                [edit] if is(edit, "--edit") => (Mode::Edit, None),
                [flag, id] if is(flag, "--profile") => {
                    (Mode::View, Some(parse_profile(id.as_ref())?))
                }
                [edit, flag, id] if is(edit, "--edit") && is(flag, "--profile") => {
                    (Mode::Edit, Some(parse_profile(id.as_ref())?))
                }
                [flag, id, edit] if is(flag, "--profile") && is(edit, "--edit") => {
                    (Mode::Edit, Some(parse_profile(id.as_ref())?))
                }
                _ => return Err("Invalid command or arguments."),
            };
            (vault, resource, mode, profile)
        }
        _ => return Err("Invalid command or arguments."),
    };
    let (vault, resource) = document_scope(vault.as_ref(), resource.as_ref())?;
    Ok(Command::Open {
        vault,
        resource,
        mode,
        profile,
    })
}

fn document_scope(vault: &OsStr, resource: &OsStr) -> Result<(VaultId, ResourceId), &'static str> {
    let vault = identifier(vault)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid vault ID.")?;
    let resource = identifier(resource)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid resource ID.")?;
    Ok((VaultId(vault), ResourceId(resource)))
}

fn report_open_receipt(result: Result<OpenReceipt, &'static str>) -> ExitCode {
    match result {
        Ok(receipt) => {
            println!("Open request pending.");
            println!(
                "Open receipt {:032x} {:032x}",
                u128::from_be_bytes(receipt.request.0),
                u128::from_be_bytes(receipt.session.0)
            );
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn open_application(
    vault: VaultId,
    resource: ResourceId,
    mode: Mode,
    profile: Option<ProfileId>,
) -> Result<OpenReceipt, &'static str> {
    let profile = match profile {
        Some(profile) => profile,
        None => {
            let page = request_profiles(profiles::Request {
                vault,
                resource,
                after: None,
            })?;
            sole_application(&page, mode)?
        }
    };
    submit_application(vault, resource, mode, Some(profile))
}

fn sole_application(page: &profiles::Page, mode: Mode) -> Result<ProfileId, &'static str> {
    const CHOOSE: &str =
        "Use vault-cli applications to choose an approved profile, then pass --profile.";
    let mut eligible = page
        .entries
        .iter()
        .filter(|entry| mode == Mode::View || entry.edit_granted);
    if page.more {
        return Err(CHOOSE);
    }
    let Some(entry) = eligible.next() else {
        return Err(match mode {
            Mode::View => "No approved application is available for this resource.",
            Mode::Edit => "No approved application is available for editing this resource.",
        });
    };
    if eligible.next().is_some() {
        return Err(CHOOSE);
    }
    Ok(entry.profile)
}

fn parse_profile(value: &OsStr) -> Result<ProfileId, &'static str> {
    identifier(value)
        .filter(|id| *id != [0; 16])
        .map(ProfileId)
        .ok_or("Invalid execution profile ID.")
}

fn recovery_scope(vault: &OsStr, lost: &OsStr) -> Result<(VaultId, [u8; 16]), &'static str> {
    let vault = identifier(vault)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid vault ID.")?;
    let lost = identifier(lost)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid lost credential ID.")?;
    Ok((VaultId(vault), lost))
}

fn import_scope(vault: &OsStr, collection: &OsStr) -> Result<(VaultId, [u8; 16]), &'static str> {
    let vault = identifier(vault)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid vault ID.")?;
    let collection = identifier(collection)
        .filter(|id| *id != [0; 16])
        .ok_or("Invalid collection ID.")?;
    Ok((VaultId(vault), collection))
}

fn parse_shortcut<T: AsRef<OsStr>>(path: &OsStr, options: &[T]) -> Result<Shortcut, &'static str> {
    let path = path
        .to_str()
        .filter(|path| migration_link::valid_shortcut_path(path))
        .map(PathBuf::from)
        .ok_or("Choose an absolute local path ending in .lnk.")?;
    let (options, remainder) = options.as_chunks::<2>();
    if !remainder.is_empty() || options.len() > 2 {
        return Err("Supply a value for each shortcut option.");
    }
    let mut shortcut = Shortcut {
        path,
        profile: None,
        anchor: None,
    };
    for [flag, id] in options {
        match flag.as_ref().to_str() {
            Some("--profile") if shortcut.profile.is_none() => {
                shortcut.profile = Some(parse_profile(id.as_ref())?);
            }
            Some("--anchor") if shortcut.anchor.is_none() => {
                let id = identifier(id.as_ref())
                    .filter(|id| *id != [0; 16])
                    .ok_or("Invalid mapped file ID.")?;
                shortcut.anchor = Some(ResourceId(id));
            }
            _ => return Err("Choose at most one --profile and one --anchor for the shortcut."),
        }
    }
    Ok(shortcut)
}

mod collection_setup;
mod export;
mod inventory;
mod protected_history;
mod protected_share_source;
mod recovery;
mod restore;
mod sharing;

#[cfg(windows)]
fn associate(vault: VaultId, instance: &str, assisted: bool) -> Result<(), &'static str> {
    use std::io::{self, IsTerminal, Write};

    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Run key association in an interactive Windows terminal.");
    }
    let mut terminal = io::stderr().lock();
    writeln!(
        terminal,
        "Keep the selected security key connected and follow its prompt. Press Enter to start."
    )
    .and_then(|_| terminal.flush())
    .map_err(|_| "Could not show the association instructions.")?;
    drop(terminal);
    let mut confirmation = String::new();
    if io::stdin()
        .read_line(&mut confirmation)
        .map_err(|_| "Could not read confirmation.")?
        == 0
        || !confirmation.trim_end_matches(['\r', '\n']).is_empty()
    {
        return Err("Association was not confirmed.");
    }

    if assisted {
        vault_cli::association_requests::associate_assisted(vault, instance)
    } else {
        vault_cli::association_requests::associate(vault, instance)
    }
}

#[cfg(not(windows))]
fn associate(_vault: VaultId, _instance: &str, _assisted: bool) -> Result<(), &'static str> {
    Err("Key association requires the installed Mexasafe Windows service.")
}

#[cfg(windows)]
fn enroll(vault: VaultId) -> Result<[u8; 16], &'static str> {
    use vault_cli::enrollment_requests::{Receipt, enroll};
    use vault_protocol::broker::enrollment::State;

    let Receipt { ticket, state } = enroll(vault, || {
        println!("Complete the security-key prompts to enroll.");
    })?;
    match state {
        State::Committed(record) | State::ReadyToAssociate(record) => Ok(record),
        State::Failed => Err("Enrollment failed or was canceled."),
        State::Unconfirmed | State::Pending(_) => {
            eprintln!("Enrollment receipt {:032x}", u128::from_be_bytes(ticket.0));
            Err("The service could not confirm whether enrollment was committed.")
        }
    }
}

#[cfg(not(windows))]
fn enroll(_vault: VaultId) -> Result<[u8; 16], &'static str> {
    Err("Hardware-key enrollment requires the installed Mexasafe Windows service.")
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_status_takes_no_vault_or_resource_arguments() {
        assert_eq!(
            super::parse(&["service-status"]),
            Ok(super::Command::ServiceStatus)
        );
        assert!(super::parse(&["service-status", "00112233445566778899aabbccddeeff"]).is_err());
        assert_eq!(
            super::parse(&["service-status", "--help"]),
            Ok(super::Command::Help)
        );
    }

    use super::*;

    #[test]
    fn shared_open_requires_an_explicit_profile_and_defaults_to_view() {
        let vault = "01010101010101010101010101010101";
        let resource = "02020202020202020202020202020202";
        let profile = "03030303030303030303030303030303";
        assert_eq!(
            parse(&["open-shared", vault, resource, "--profile", profile]),
            Ok(Command::SharedView {
                vault: VaultId([1; 16]),
                resource: ResourceId([2; 16]),
                profile: ProfileId([3; 16]),
                mode: Mode::View,
            }),
        );
        assert!(parse(&["open-shared", vault, resource]).is_err());
        assert_eq!(
            parse(&[
                "open-shared",
                vault,
                resource,
                "--profile",
                profile,
                "--edit"
            ]),
            Ok(Command::SharedView {
                vault: VaultId([1; 16]),
                resource: ResourceId([2; 16]),
                profile: ProfileId([3; 16]),
                mode: Mode::Edit,
            })
        );
    }

    const VAULT: &str = "00112233445566778899aabbccddeeff";
    const RESOURCE: &str = "FFEEDDCCBBAA99887766554433221100";

    #[test]
    fn restore_file_keeps_the_retained_version_and_current_base_explicit() {
        let retained = "01010101010101010101010101010101";
        let current = "02020202020202020202020202020202";
        assert!(
            matches!(parse(&["restore-file", VAULT, RESOURCE, retained, current]),
            Ok(Command::Restore(restore_protocol::Request::Start(start))) if start.retained == VersionId([1; 16]) && start.current == VersionId([2; 16]))
        );
        assert!(parse(&["restore-file", VAULT, RESOURCE, retained, retained]).is_err());
        assert!(parse(&["restore-file", VAULT, RESOURCE, retained]).is_err());
        assert!(matches!(
            parse(&["restore-deleted-file", VAULT, RESOURCE, current, current]),
            Ok(Command::Restore(restore_protocol::Request::StartDeleted(start)))
                if start.retained == VersionId([2; 16]) && start.removed == start.retained
        ));
        assert!(parse(&["restore-deleted-file", VAULT, RESOURCE, retained]).is_err());
        assert_eq!(
            parse(&["restore-file-status", retained]),
            Ok(Command::Restore(restore_protocol::Request::Status(
                RequestId([1; 16])
            )))
        );
    }

    #[test]
    fn delete_file_keeps_the_exact_current_version_and_receipt() {
        let current = "02020202020202020202020202020202";
        assert!(matches!(parse(&["delete-file", VAULT, RESOURCE, current]),
            Ok(Command::Delete(delete::Request::Start(start))) if start.current == VersionId([2; 16])));
        assert!(parse(&["delete-file", VAULT, RESOURCE]).is_err());
        assert_eq!(
            parse(&["delete-file-status", current]),
            Ok(Command::Delete(delete::Request::Status(RequestId([2; 16]))))
        );
    }

    #[test]
    fn sharing_keeps_the_recipient_and_mode_explicit() {
        let recipient = "102030405060708090a0b0c0d0e0f001";
        let invite = Invitation {
            vault: VaultId(identifier(OsStr::new(VAULT)).unwrap()),
            resource: ResourceId(identifier(OsStr::new(RESOURCE)).unwrap()),
            recipient: identifier(OsStr::new(recipient)).unwrap(),
            mode: Mode::View,
        };
        assert_eq!(
            parse(&["share", VAULT, RESOURCE, recipient]),
            Ok(Command::Share(ShareRequest::Start(invite)))
        );
        assert_eq!(
            parse(&["share", VAULT, RESOURCE, recipient, "--edit"]),
            Ok(Command::Share(ShareRequest::Start(Invitation {
                mode: Mode::Edit,
                ..invite
            })))
        );
        assert_eq!(
            parse(&["share-remove", VAULT, RESOURCE, recipient]),
            Ok(Command::Share(ShareRequest::Remove(invite)))
        );
        assert_eq!(
            parse(&["host-share-remove", VAULT, RESOURCE, recipient]),
            Ok(Command::Share(ShareRequest::RemoveHosted(invite)))
        );
        assert!(parse(&["host-share-remove", VAULT, RESOURCE, recipient, "--edit"]).is_err());
        assert_eq!(
            parse(&["host-share-reinstate", VAULT, RESOURCE, recipient]),
            Ok(Command::Share(ShareRequest::ReinstateHosted(invite)))
        );
        assert!(parse(&["host-share-reinstate", VAULT, RESOURCE, recipient, "--edit"]).is_err());
        let ticket = RequestId(invite.recipient);
        assert_eq!(
            parse(&["share-accept", recipient]),
            Ok(Command::Share(ShareRequest::Join(ticket)))
        );
        assert_eq!(
            parse(&["share-status", recipient]),
            Ok(Command::Share(ShareRequest::Status(ticket)))
        );
        assert!(parse(&["share", VAULT, RESOURCE, recipient, "--owner"]).is_err());
        assert!(parse(&["share", VAULT, RESOURCE, "00000000000000000000000000000000"]).is_err());
        assert!(parse(&["share-accept", recipient, VAULT]).is_err());
    }

    #[test]
    fn sqlite_open_requires_an_exact_database_and_operation_set() {
        let vault = VaultId(identifier(OsStr::new(VAULT)).unwrap());
        let resource = ResourceId(identifier(OsStr::new(RESOURCE)).unwrap());
        assert_eq!(
            parse(&["database-open", VAULT, RESOURCE]),
            Ok(Command::DatabaseOpen {
                vault,
                resource,
                access: Access::Read
            })
        );
        assert_eq!(
            parse(&["database-open", VAULT, RESOURCE, "--write-only"]),
            Ok(Command::DatabaseOpen {
                vault,
                resource,
                access: Access::Write
            })
        );
        assert_eq!(
            parse(&["sqlite-open", VAULT, RESOURCE, "--read-write"]),
            Ok(Command::DatabaseOpen {
                vault,
                resource,
                access: Access::ReadWrite
            })
        );
        assert!(parse(&["sqlite-open", VAULT, RESOURCE, "--edit"]).is_err());
        assert!(parse(&["sqlite-open", VAULT, "00000000000000000000000000000000"]).is_err());
    }

    #[test]
    fn folder_setup_creates_the_empty_mexasafe_folder() {
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        let package = r"E:\Recovery\folder.mxrec";
        assert_eq!(
            parse(&["folder-setup", VAULT, RESOURCE, package]),
            Ok(Command::Import {
                kind: Kind::DedicatedRoot,
                vault,
                collection,
                source: String::new(),
                package: PathBuf::from(package),
                shortcut: None,
            }),
        );
        assert_eq!(
            parse(&["folder-setup-status", VAULT, RESOURCE]),
            Ok(Command::ImportStatus {
                kind: Kind::DedicatedRoot,
                vault,
                collection,
            }),
        );
        assert!(parse(&["folder-setup", VAULT, RESOURCE]).is_err());
    }

    #[test]
    fn sqlite_setup_requires_an_offline_package_and_has_no_source_argument() {
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        let package = r"E:\Recovery\sqlite.mxrec";
        assert_eq!(
            parse(&["sqlite-setup", VAULT, RESOURCE, package]),
            Ok(Command::Import {
                kind: Kind::Sqlite,
                vault,
                collection,
                source: String::new(),
                package: PathBuf::from(package),
                shortcut: None,
            }),
        );
        assert_eq!(
            parse(&["sqlite-setup-status", VAULT, RESOURCE]),
            Ok(Command::ImportStatus {
                kind: Kind::Sqlite,
                vault,
                collection
            }),
        );
        assert!(parse(&["sqlite-setup", VAULT, RESOURCE, r"D:\Source.db", package]).is_err());
        assert!(parse(&["sqlite-setup", VAULT, RESOURCE, ""]).is_err());
    }

    #[test]
    fn postgres_setup_requires_an_offline_package_and_has_distinct_status() {
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        let package = r"E:\Recovery\postgres.mxrec";
        assert_eq!(
            parse(&["postgres-setup", VAULT, RESOURCE, package]),
            Ok(Command::Import {
                kind: Kind::Postgres,
                vault,
                collection,
                source: String::new(),
                package: PathBuf::from(package),
                shortcut: None,
            }),
        );
        assert_eq!(
            parse(&["postgres-setup-status", VAULT, RESOURCE]),
            Ok(Command::ImportStatus {
                kind: Kind::Postgres,
                vault,
                collection
            }),
        );
        assert!(
            parse(&[
                "postgres-setup",
                VAULT,
                RESOURCE,
                "pg.example.invalid",
                package
            ])
            .is_err()
        );
        assert!(parse(&["postgres-setup", VAULT, RESOURCE, ""]).is_err());
    }

    #[test]
    fn first_import_uses_two_ids_and_a_bounded_explicit_source_path() {
        let package = r"E:\package.mxrec";
        let source = r"D:\Source\draft.txt";
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        assert_eq!(
            parse(&["import-first-status", VAULT, RESOURCE]),
            Ok(Command::ImportStatus {
                kind: Kind::Document,
                vault,
                collection
            })
        );
        assert!(parse(&["import-first-status", VAULT, RESOURCE, source]).is_err());
        for source in [
            source,
            r"D:\Source\no-extension",
            r"D:\Source\design.opaque-data",
        ] {
            assert_eq!(
                parse(&["import-first", VAULT, RESOURCE, source, package]),
                Ok(Command::Import {
                    kind: Kind::Document,
                    vault,
                    collection,
                    source: source.into(),
                    package: PathBuf::from(package),
                    shortcut: None,
                })
            );
        }
        assert!(
            parse(&[
                "import-first",
                VAULT,
                RESOURCE,
                r"D:\draft.txt:stream",
                package
            ])
            .is_err()
        );
        assert!(parse(&["import-first", VAULT, RESOURCE, source, package, "surplus"]).is_err());
    }

    #[test]
    fn migration_shortcut_accepts_an_explicit_local_link_and_optional_opaque_anchor() {
        let shortcut = r"D:\Protected Folder.LNK";
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        assert_eq!(
            parse(&["migrate-folder-shortcut", VAULT, RESOURCE, shortcut]),
            Ok(Command::MigrationShortcut {
                vault,
                collection,
                shortcut: Shortcut {
                    path: shortcut.into(),
                    profile: None,
                    anchor: None,
                },
            })
        );
        assert_eq!(
            parse(&[
                "migrate-folder-shortcut",
                VAULT,
                RESOURCE,
                shortcut,
                "--anchor",
                RESOURCE,
                "--profile",
                VAULT,
            ]),
            Ok(Command::MigrationShortcut {
                vault,
                collection,
                shortcut: Shortcut {
                    path: shortcut.into(),
                    profile: Some(ProfileId(vault.0)),
                    anchor: Some(ResourceId(collection)),
                },
            })
        );
        for path in [
            "folder.lnk",
            r"\\other\folder.lnk",
            r"D:\folder.lnk:stream",
            r"D:\folder.txt",
        ] {
            assert!(parse(&["migrate-folder-shortcut", VAULT, RESOURCE, path]).is_err());
        }
        assert!(
            parse(&[
                "migrate-folder-shortcut",
                VAULT,
                RESOURCE,
                shortcut,
                "--anchor",
                r"D:\file"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "migrate-folder-shortcut",
                VAULT,
                RESOURCE,
                shortcut,
                "--anchor",
                "00000000000000000000000000000000"
            ])
            .is_err()
        );
        assert!(
            parse_shortcut(
                OsStr::new(shortcut),
                &["--profile", VAULT, "--profile", RESOURCE]
            )
            .is_err()
        );
    }

    #[test]
    fn folder_migration_uses_a_separate_operation_and_requires_a_local_source() {
        let package = r"E:\package.mxrec";
        let source = r"D:\Selected Folder";
        let shortcut = r"D:\Protected Folder.lnk";
        let (vault, collection) = import_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        assert_eq!(
            parse(&["migrate-folder-status", VAULT, RESOURCE]),
            Ok(Command::ImportStatus {
                kind: Kind::Folder,
                vault,
                collection
            })
        );
        assert_eq!(
            parse(&["migrate-folder", VAULT, RESOURCE, source, package]),
            Ok(Command::Import {
                kind: Kind::Folder,
                vault,
                collection,
                source: source.into(),
                package: package.into(),
                shortcut: None,
            })
        );
        assert_eq!(
            parse(&[
                "migrate-folder",
                VAULT,
                RESOURCE,
                source,
                package,
                "--shortcut",
                shortcut,
                "--profile",
                RESOURCE,
            ]),
            Ok(Command::Import {
                kind: Kind::Folder,
                vault,
                collection,
                source: source.into(),
                package: package.into(),
                shortcut: Some(Shortcut {
                    path: shortcut.into(),
                    profile: Some(ProfileId(collection)),
                    anchor: None,
                }),
            })
        );
        assert!(
            parse(&[
                "import-first",
                VAULT,
                RESOURCE,
                source,
                package,
                "--shortcut",
                shortcut
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "migrate-folder",
                VAULT,
                RESOURCE,
                source,
                package,
                "--shortcut"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "migrate-folder",
                VAULT,
                RESOURCE,
                source,
                package,
                "--shortcut",
                "Protected Folder.lnk"
            ])
            .is_err()
        );
        assert!(parse(&["migrate-folder", VAULT, RESOURCE, r"\\host\share", package]).is_err());
        assert!(parse(&["migrate-folder", VAULT, RESOURCE, source]).is_err());
        assert!(parse(&["migrate-folder-status", VAULT, RESOURCE, package]).is_err());
    }

    #[test]
    fn folder_inventory_takes_one_local_path_and_displays_the_policy_fingerprint() {
        let source = r"D:\Selected Folder";
        assert_eq!(
            parse(&["inventory-folder", source]),
            Ok(Command::InventoryFolder {
                path: source.into(),
                permissions: false
            })
        );
        assert_eq!(
            parse(&["inventory-folder", source, "--permissions"]),
            Ok(Command::InventoryFolder {
                path: source.into(),
                permissions: true
            })
        );
        assert!(parse(&["inventory-folder", r"\\host\share"]).is_err());
        assert!(parse(&["inventory-folder", source, "package"]).is_err());
        let summary = vault_protocol::broker::inventory::Summary {
            fingerprint: [0x9c; 32],
            entries: 2,
            bytes: 2345,
        };
        assert_eq!(
            inventory::display(summary),
            format!(
                "Inventory fingerprint {}\n2 entries, 2345 bytes",
                "9c".repeat(32)
            )
        );
    }

    #[test]
    fn recovery_requires_explicit_revocation_and_two_nonzero_ids() {
        let (vault, lost) = recovery_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        assert_eq!(
            parse(&["recover-status", VAULT, RESOURCE]),
            Ok(Command::RecoverStatus { vault, lost })
        );
        assert!(parse(&["recover-status", VAULT, RESOURCE, "extra"]).is_err());
        assert!(parse(&["recover-status", VAULT, "00000000000000000000000000000000"]).is_err());
        let package = r"E:\mexasafe-recovery.mxrec";
        assert_eq!(
            parse(&["recover", VAULT, RESOURCE, package, "--confirm-revoke"]),
            Ok(Command::Recover {
                vault: VaultId(identifier(OsStr::new(VAULT)).unwrap()),
                lost: identifier(OsStr::new(RESOURCE)).unwrap(),
                package: PathBuf::from(package),
            })
        );
        assert!(parse(&["recover", VAULT, RESOURCE, package]).is_err());
        assert!(
            parse(&[
                "recover",
                VAULT,
                RESOURCE,
                package,
                "--confirm-revoke",
                "secret"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "recover",
                VAULT,
                "00000000000000000000000000000000",
                package,
                "--confirm-revoke"
            ])
            .is_err()
        );
    }

    #[test]
    fn enrollment_command_accepts_only_a_nonzero_vault_id() {
        assert_eq!(
            parse(&["enroll", VAULT]),
            Ok(Command::Enroll(VaultId(
                identifier(OsStr::new(VAULT)).unwrap()
            )))
        );
        assert_eq!(parse(&["enroll", "--help"]), Ok(Command::Help));
        assert!(parse(&["enroll", "00000000000000000000000000000000"]).is_err());
        assert!(parse(&["enroll", "C:\\vault.db"]).is_err());
        assert!(parse(&["enroll", VAULT, "--replace"]).is_err());
    }

    #[test]
    fn association_requires_an_exact_vault_and_single_device_instance() {
        let device = r"HID\VID_1234&PID_5678\1";
        assert_eq!(
            parse(&["associate", VAULT, device]),
            Ok(Command::Associate {
                vault: VaultId(identifier(OsStr::new(VAULT)).unwrap()),
                instance: device.into(),
                assisted: false,
            })
        );
        assert!(parse(&["associate", VAULT, "one\ntwo"]).is_err());
        assert!(parse(&["associate", VAULT, ""]).is_err());
        assert!(parse(&["associate", "bad", device]).is_err());
        assert!(parse(&["associate", VAULT, device, "--force"]).is_err());
    }

    #[test]
    fn folder_open_sorts_explicit_resources_and_rejects_duplicates() {
        let second = "04040404040404040404040404040404";
        let profile = "05050505050505050505050505050505";
        let vault = VaultId(identifier(VAULT.as_ref()).unwrap());
        let mut resources = vec![
            identifier(second.as_ref()).unwrap(),
            identifier(RESOURCE.as_ref()).unwrap(),
        ];
        resources.sort_unstable();
        assert_eq!(
            parse(&["folder-open", VAULT, "--profile", profile, second, RESOURCE]),
            Ok(Command::FolderOpen {
                vault,
                profile: ProfileId([5; 16]),
                resources,
            })
        );
        assert!(
            parse(&[
                "folder-open",
                VAULT,
                "--profile",
                profile,
                RESOURCE,
                RESOURCE
            ])
            .is_err()
        );
        assert!(parse(&["folder-open", VAULT, "--profile", profile, RESOURCE]).is_err());
    }

    #[test]
    fn metadata_open_requires_an_explicit_profile_and_cannot_request_edit() {
        let (vault, resource) = document_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        let profile_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            parse(&["metadata-open", VAULT, RESOURCE, "--profile", profile_id]),
            Ok(Command::MetadataOpen {
                vault,
                resource,
                profile: ProfileId([0xaa; 16])
            }),
        );
        assert!(parse(&["metadata-open", VAULT, RESOURCE]).is_err());
        assert_eq!(
            parse(&["metadata-resources", VAULT, "--after", RESOURCE]),
            Ok(Command::MetadataResources(resources::Request {
                vault,
                after: Some(resource)
            }))
        );
        assert!(parse(&["metadata-resources", VAULT, "--after"]).is_err());
        assert!(
            parse(&[
                "metadata-open",
                VAULT,
                RESOURCE,
                "--profile",
                profile_id,
                "--edit"
            ])
            .is_err()
        );
    }

    #[test]
    fn application_discovery_accepts_only_an_exact_scope_and_optional_cursor() {
        let (vault, resource) = document_scope(OsStr::new(VAULT), OsStr::new(RESOURCE)).unwrap();
        let after = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for (arguments, cursor) in [
            (vec!["applications", VAULT, RESOURCE], None),
            (
                vec!["applications", VAULT, RESOURCE, "--after", after],
                Some(ProfileId([0xaa; 16])),
            ),
        ] {
            assert_eq!(
                parse(&arguments),
                Ok(Command::Applications(profiles::Request {
                    vault,
                    resource,
                    after: cursor
                })),
            );
        }
        assert!(parse(&["applications", VAULT, RESOURCE, "--after"]).is_err());
        assert!(
            parse(&[
                "applications",
                VAULT,
                RESOURCE,
                "--after",
                "0".repeat(32).as_str()
            ])
            .is_err()
        );
        assert!(parse(&["applications", VAULT, "unknown.ext"]).is_err());
    }

    #[test]
    fn open_selects_a_profile_only_when_the_complete_list_has_one_for_the_requested_mode() {
        let view = ProfileId([2; 16]);
        let edit = ProfileId([3; 16]);
        let mut page = profiles::Page {
            entries: vec![profiles::Entry {
                profile: view,
                label: "Viewer".into(),
                edit_granted: false,
                checkpoint_resume: false,
            }],
            more: false,
        };
        assert_eq!(sole_application(&page, Mode::View), Ok(view));
        assert!(
            sole_application(&page, Mode::Edit)
                .unwrap_err()
                .contains("No approved application")
        );
        page.more = true;
        assert!(
            sole_application(&page, Mode::View)
                .unwrap_err()
                .contains("--profile")
        );
        page.more = false;
        page.entries.push(profiles::Entry {
            profile: edit,
            label: "Editor".into(),
            edit_granted: true,
            checkpoint_resume: false,
        });
        assert_eq!(sole_application(&page, Mode::Edit), Ok(edit));
        assert!(
            sole_application(&page, Mode::View)
                .unwrap_err()
                .contains("--profile")
        );
        page.entries.clear();
        assert!(
            sole_application(&page, Mode::View)
                .unwrap_err()
                .contains("No approved application")
        );
    }

    #[test]
    fn open_uses_view_by_default_and_edit_only_on_request() {
        let expected = |mode, profile| Command::Open {
            vault: VaultId([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]),
            resource: ResourceId([
                0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x00,
            ]),
            mode,
            profile,
        };
        assert_eq!(
            parse(&["open", VAULT, RESOURCE]),
            Ok(expected(Mode::View, None))
        );
        assert_eq!(
            parse(&["open", VAULT, RESOURCE, "--edit"]),
            Ok(expected(Mode::Edit, None))
        );
        assert_eq!(
            parse(&[
                "open",
                VAULT,
                RESOURCE,
                "--profile",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ]),
            Ok(expected(Mode::View, Some(ProfileId([0xaa; 16]))))
        );
        assert_eq!(
            parse(&[
                "open",
                VAULT,
                RESOURCE,
                "--edit",
                "--profile",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ]),
            Ok(expected(Mode::Edit, Some(ProfileId([0xbb; 16]))))
        );
    }

    #[test]
    fn protected_folder_unlock_requires_two_nonzero_ids() {
        let vault = "11".repeat(16);
        let collection = "22".repeat(16);
        let zero = "00".repeat(16);
        assert_eq!(
            parse(&["unlock-folder", &vault, &collection]),
            Ok(Command::UnlockFolder {
                vault: VaultId([0x11; 16]),
                collection: [0x22; 16],
            })
        );
        assert!(parse(&["unlock-folder", &zero, &collection]).is_err());
        assert!(parse(&["unlock-folder", &vault, &zero]).is_err());
        assert!(parse(&["unlock-folder", &vault, "bad"]).is_err());
    }

    #[test]
    fn open_controls_require_both_nonzero_receipt_ids() {
        let request = "11".repeat(16);
        let session = "22".repeat(16);
        let zero = "00".repeat(16);
        let receipt = OpenReceipt {
            request: RequestId([0x11; 16]),
            session: SessionId([0x22; 16]),
        };
        assert_eq!(
            parse(&["open-status", &request, &session]),
            Ok(Command::OpenStatus(receipt))
        );
        assert_eq!(
            parse(&["open-cancel", &request, &session]),
            Ok(Command::OpenCancel(receipt))
        );
        for command in ["open-status", "open-cancel"] {
            assert!(parse(&[command, &request]).is_err());
            assert!(parse(&[command, &zero, &session]).is_err());
            assert!(parse(&[command, &request, &zero]).is_err());
            assert!(parse(&[command, &request, "bad"]).is_err());
            assert!(parse(&[command, &request, &session, "--edit"]).is_err());
        }
    }

    #[test]
    fn export_accepts_opaque_filenames_and_requires_exact_version_and_ticket() {
        const VERSION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for destination in [
            r"D:\Synthetic Workspace\extensionless",
            r"D:\Synthetic Workspace\sample.unknown",
        ] {
            assert!(matches!(
                parse(&["export", VAULT, RESOURCE, VERSION, destination]),
                Ok(Command::Export { version: parsed_version, destination: parsed, .. })
                    if parsed_version == VersionId([0xaa; 16]) && parsed == destination
            ));
        }
        assert!(parse(&["export", VAULT, RESOURCE, "latest", r"D:\export"]).is_err());
        assert!(parse(&["export", VAULT, RESOURCE, VERSION, r"D:\export:stream"]).is_err());
        assert!(parse(&["export", VAULT, RESOURCE, VERSION, r"\\server\share\export"]).is_err());
        assert_eq!(
            parse(&["export-status", VERSION]),
            Ok(Command::ExportStatus {
                ticket: RequestId([0xaa; 16]),
                vault: None
            })
        );
        assert!(matches!(
            parse(&["export-status", VERSION, "--vault", VAULT]),
            Ok(Command::ExportStatus { ticket, vault: Some(vault) })
                if ticket == RequestId([0xaa; 16]) && Some(vault.0) == identifier(OsStr::new(VAULT))
        ));
        assert!(parse(&["export-status", VERSION, "--vault", "latest"]).is_err());
        assert!(parse(&["export-status", "00000000000000000000000000000000"]).is_err());
    }

    #[test]
    fn invalid_inputs_cannot_become_open_requests() {
        assert_eq!(
            parse(&["open", "C:\\private.txt", RESOURCE]),
            Err("Invalid vault ID.")
        );
        assert_eq!(
            parse(&["open", VAULT, "ffeeddccbbaa9988776655443322110g"]),
            Err("Invalid resource ID.")
        );
        assert!(parse(&["open", VAULT, RESOURCE, "--export"]).is_err());
        assert_eq!(
            parse(&[
                "open",
                VAULT,
                RESOURCE,
                "--profile",
                r"C:\Program Files\Editor.exe"
            ]),
            Err("Invalid execution profile ID.")
        );
        assert_eq!(parse(&["open", "--help"]), Ok(Command::Help));
    }
}
