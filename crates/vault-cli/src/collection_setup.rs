use std::path::Path;

use vault_protocol::{VaultId, broker::import::Kind};

#[cfg(windows)]
use {
    vault_cli::setup_requests::{folder_capacity_message, inspect_state, start_setup},
    vault_protocol::broker::import::State,
};

#[cfg(windows)]
pub(super) fn run(
    kind: Kind,
    vault: VaultId,
    collection: [u8; 16],
    source: &str,
    path: &Path,
) -> Result<[u8; 16], &'static str> {
    use super::recovery::read_material;

    let status = start_setup(
        kind,
        vault,
        collection,
        source,
        read_material(path)?,
        match kind {
            Kind::Document => Some("Review and approve the first import in the hardware prompt."),
            Kind::Folder => Some("Review and approve folder migration in the hardware prompt."),
            Kind::DedicatedRoot => Some("Review and approve creation of the Mexasafe folder."),
            Kind::Sqlite => Some("Review and approve SQLite setup in the hardware prompt."),
            Kind::SqlServer => {
                Some("Review and approve SQL Server key setup in the hardware prompt.")
            }
            Kind::Postgres => {
                Some("Review and approve PostgreSQL key setup in the hardware prompt.")
            }
        },
    )?;
    match (kind, status) {
        (_, State::Committed(receipt)) => Ok(receipt),
        (Kind::Document, State::Declined) => Err("First import was declined."),
        (Kind::Document, State::RecoveryMaterialRejected) => {
            Err("The offline recovery package could not be verified for this collection.")
        }
        (Kind::Document, State::Failed) => {
            Err("First import failed. The source file was left in place.")
        }
        (Kind::Document, _) => {
            Err("The service did not confirm first import. Run import-first-status.")
        }
        (Kind::Sqlite, State::Declined) => Err("SQLite setup was declined."),
        (Kind::Sqlite, _) => {
            Err("The service did not confirm SQLite setup. Run sqlite-setup-status.")
        }
        (Kind::SqlServer, State::Declined) => Err("SQL Server key setup was declined."),
        (Kind::SqlServer, _) => {
            Err("The service did not confirm SQL Server key setup. Run sqlserver-setup-status.")
        }
        (Kind::Postgres, State::Declined) => Err("PostgreSQL key setup was declined."),
        (Kind::Postgres, _) => {
            Err("The service did not confirm PostgreSQL key setup. Run postgres-setup-status.")
        }
        (Kind::Folder, State::Declined) => {
            Err("Folder migration was declined. Originals remain in place.")
        }
        (Kind::Folder, State::FolderSourceChanged) => {
            Err("The source changed during migration. Review the inventory again before retrying.")
        }
        (Kind::Folder, State::FolderCapacityBlocked(reason)) => {
            Err(folder_capacity_message(reason))
        }
        (Kind::Folder, State::RecoveryMaterialRejected) => {
            Err("The offline recovery package could not be verified for this collection.")
        }
        (Kind::Folder, State::Failed) => Err(
            "Folder migration did not complete. Originals remain in place. Run migrate-folder-status.",
        ),
        (Kind::Folder, _) => Err(
            "The service did not confirm folder migration. Originals remain in place. Run migrate-folder-status.",
        ),
        (Kind::DedicatedRoot, State::Declined) => Err("Mexasafe folder creation was declined."),
        (Kind::DedicatedRoot, State::RecoveryMaterialRejected) => {
            Err("The offline recovery package could not be verified for this collection.")
        }
        (Kind::DedicatedRoot, _) => Err("The service did not confirm Mexasafe folder creation."),
    }
}

#[cfg(windows)]
pub(super) fn inspect(
    kind: Kind,
    vault: VaultId,
    collection: [u8; 16],
) -> Result<String, &'static str> {
    let state = inspect_state(kind, vault, collection)?;
    match (kind, state) {
        (Kind::Document, State::Committed(version)) => Ok(format!(
            "First import committed. Version {:032x}.", u128::from_be_bytes(version)
        )),
        (Kind::Document, State::NoSetupRecord) => Ok("No first-import setup record was found.".into()),
        (Kind::Document, State::RetryRequired) => Ok("The setup record has no completion receipt. Retry with the same source and offline package.".into()),
        (Kind::Document, _) => Err("The service did not confirm first-import status."),
        (Kind::Sqlite, State::Committed(version)) => Ok(format!(
            "SQLite setup committed. Version {:032x}.", u128::from_be_bytes(version)
        )),
        (Kind::Sqlite, State::NoSetupRecord) => Ok("No SQLite setup record was found.".into()),
        (Kind::Sqlite, State::RetryRequired) => Ok("SQLite setup has no completion receipt. Retry with the same offline package.".into()),
        (Kind::Sqlite, _) => Err("The service did not confirm SQLite setup status."),
        (Kind::SqlServer, State::Committed(receipt)) => Ok(format!(
            "SQL Server collection key initialized. Receipt {:032x}.", u128::from_be_bytes(receipt)
        )),
        (Kind::SqlServer, State::NoSetupRecord) => Ok("No SQL Server key setup record was found.".into()),
        (Kind::SqlServer, _) => Err("The service did not confirm SQL Server key setup status."),
        (Kind::Postgres, State::Committed(receipt)) => Ok(format!(
            "PostgreSQL collection key initialized. Receipt {:032x}.", u128::from_be_bytes(receipt)
        )),
        (Kind::Postgres, State::NoSetupRecord) => Ok("No PostgreSQL key setup record was found.".into()),
        (Kind::Postgres, _) => Err("The service did not confirm PostgreSQL key setup status."),
        (Kind::Folder, State::Committed(revision)) => Ok(format!(
            "Encrypted folder published. Initial root revision {:032x}. Originals remain outside protection.",
            u128::from_be_bytes(revision)
        )),
        (Kind::Folder, State::NoSetupRecord) => Ok("No folder migration checkpoint was found.".into()),
        (Kind::Folder, State::RetryRequired) => Ok("Folder migration has no publication receipt. Retry with the same source and offline package.".into()),
        (Kind::Folder, State::FolderStagedVerified) => Ok("The encrypted copy was verified. Publication still needs to finish. Resume with the same source and offline package.".into()),
        (Kind::Folder, _) => Err("The service did not confirm folder migration status."),
        (Kind::DedicatedRoot, State::Committed(revision)) => Ok(format!(
            "Mexasafe folder created. Initial root revision {:032x}.",
            u128::from_be_bytes(revision)
        )),
        (Kind::DedicatedRoot, State::NoSetupRecord) => Ok("The Mexasafe folder has not been created.".into()),
        (Kind::DedicatedRoot, State::RetryRequired) => {
            Ok("Mexasafe folder setup is incomplete. Retry with the same offline package.".into())
        }
        (Kind::DedicatedRoot, _) => Err("The service did not confirm Mexasafe folder status."),
    }
}

#[cfg(not(windows))]
pub(super) fn run(
    kind: Kind,
    _vault: VaultId,
    _collection: [u8; 16],
    _source: &str,
    _path: &Path,
) -> Result<[u8; 16], &'static str> {
    Err(match kind {
        Kind::Document => "First-document import requires the installed Mexasafe Windows service.",
        Kind::Folder => "Folder migration requires the installed Mexasafe Windows service.",
        Kind::Sqlite => "SQLite setup requires the installed Mexasafe Windows service.",
        Kind::Postgres => "PostgreSQL key setup requires the installed Mexasafe Windows service.",
        Kind::SqlServer => "SQL Server key setup requires the installed Mexasafe Windows service.",
        Kind::DedicatedRoot => "Mexasafe folder creation requires the installed Windows service.",
    })
}

#[cfg(not(windows))]
pub(super) fn inspect(
    kind: Kind,
    _vault: VaultId,
    _collection: [u8; 16],
) -> Result<String, &'static str> {
    Err(match kind {
        Kind::Document => "First-import status requires the installed Mexasafe Windows service.",
        Kind::Folder => "Folder migration status requires the installed Mexasafe Windows service.",
        Kind::DedicatedRoot => "Mexasafe folder status requires the installed Windows service.",
        Kind::Sqlite => "SQLite setup status requires the installed Mexasafe Windows service.",
        Kind::SqlServer => "SQL Server key status requires the installed Mexasafe Windows service.",
        Kind::Postgres => {
            "PostgreSQL key setup status requires the installed Mexasafe Windows service."
        }
    })
}
