//! SQL Server operation selection reached through Manage vault → More.

use vault_protocol::{ResourceId, VaultId, database::Access};
use windows_sys::{Win32::Foundation::HWND, core::w};

use super::{
    VAULT_FIELD, browse_databases, check_database_permissions, read_id, status, submit_database,
};
use crate::dialogs::{task_button, task_dialog};

const CREATE: i32 = 1910;
const UPDATE: i32 = 1911;
const DELETE: i32 = 1912;
const BACKUP: i32 = 1913;
const RECOVER: i32 = 1914;

pub(super) fn open(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(window, "Choose a vault to use SQL Server.");
        return;
    };
    let buttons = [
        task_button(CREATE, w!("Create records")),
        task_button(UPDATE, w!("Update records")),
        task_button(DELETE, w!("Delete records")),
        task_button(BACKUP, w!("Back up database")),
        task_button(RECOVER, w!("Recover to a point in time")),
    ];
    let choice = task_dialog(
        window,
        w!("Mexasafe · SQL Server"),
        w!("Choose a SQL Server operation"),
        "Choose the operation to approve with your security key.",
        &buttons,
        false,
    );
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(vault) {
        return;
    }
    let access = match choice {
        Ok(CREATE) => Access::Create,
        Ok(UPDATE) => Access::Update,
        Ok(DELETE) => Access::Delete,
        Ok(BACKUP) => Access::Backup,
        Ok(RECOVER) => Access::Restore,
        Ok(_) => return,
        Err(reason) => return status(window, reason),
    };
    browse_databases(window, vault, access, None);
}

pub(super) fn open_selected_database(
    window: HWND,
    vault: VaultId,
    resource: ResourceId,
    access: Access,
) {
    if Access::SCOPED_WRITE.contains(&access) {
        submit_database(window, vault, resource, access);
    } else {
        check_database_permissions(window, vault, resource, access);
    }
}
