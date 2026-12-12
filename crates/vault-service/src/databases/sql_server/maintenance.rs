//! Hardware-approved backup and staged recovery calls to the SQL control database.

use std::io;
use vault_protocol::{
    ResourceId,
    database::{BackupKind, valid_restore_time},
};

use super::odbc::{Connection, Parameter, Statement};

const BACKUP: &str = "EXEC mexasafe.backup_one @resource = ?, @operation = ?, @kind = ?";
const RESTORE_STAGE: &str =
    "EXEC mexasafe.stage_recovery @resource = ?, @operation = ?, @unix_seconds = ?";
const RESTORE_STEP: &str = "EXEC mexasafe.recovery_step @resource = ?, @operation = ?";
const PUBLISH: &str = "EXEC mexasafe.publish_recovery @resource = ?, @operation = ?";
const STEP_SECONDS: usize = 60;
const MAX_LOG_STEPS: usize = 128;

pub(super) enum Action {
    Backup(BackupKind),
    Restore(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Completed,
    Refused,
    Unconfirmed,
}

pub(super) fn run(
    connection: &mut Connection,
    resource: ResourceId,
    action: Action,
    current: impl Fn() -> io::Result<()> + Sync,
) -> Outcome {
    if resource.0 == [0; 16] || current().is_err() {
        return Outcome::Refused;
    }
    let Ok(operation) = crate::documents::fresh_id() else {
        return Outcome::Refused;
    };
    let resource = Parameter::Bytes(&resource.0);
    let operation = Parameter::Bytes(&operation);
    match action {
        Action::Backup(kind) => {
            let kind = match kind {
                BackupKind::Full => 1,
                BackupKind::Log => 2,
            };
            confirmation(connection.execute(
                BACKUP,
                &[resource, operation, Parameter::Integer(&kind)],
                STEP_SECONDS,
                current,
                maintenance_scalar,
            ))
        }
        Action::Restore(unix_seconds) => {
            if !valid_restore_time(unix_seconds) {
                return Outcome::Refused;
            }
            let stage_parameters = [
                resource,
                operation,
                Parameter::Integer(&(unix_seconds as i64)),
            ];
            match connection.execute(
                RESTORE_STAGE,
                &stage_parameters,
                STEP_SECONDS,
                &current,
                maintenance_scalar,
            ) {
                Ok(1) => {}
                Ok(0) => return Outcome::Refused,
                _ => return Outcome::Unconfirmed,
            }
            let [resource, operation, _] = stage_parameters;
            let step_parameters = [resource, operation];
            for _ in 0..MAX_LOG_STEPS {
                match connection.execute(
                    RESTORE_STEP,
                    &step_parameters,
                    STEP_SECONDS,
                    &current,
                    maintenance_scalar,
                ) {
                    Ok(1) => {}
                    Ok(2) => {
                        return confirmation(connection.execute(
                            PUBLISH,
                            &step_parameters,
                            STEP_SECONDS,
                            &current,
                            maintenance_scalar,
                        ));
                    }
                    _ => return Outcome::Unconfirmed,
                }
            }
            Outcome::Unconfirmed
        }
    }
}

fn confirmation(result: io::Result<i64>) -> Outcome {
    match result {
        Ok(1) => Outcome::Completed,
        Ok(0) => Outcome::Refused,
        _ => Outcome::Unconfirmed,
    }
}

pub(super) fn scalar(statement: &Statement<'_>) -> io::Result<i64> {
    statement.columns(1)?;
    read_scalar(statement)
}

fn maintenance_scalar(statement: &Statement<'_>) -> io::Result<i64> {
    // BACKUP and RESTORE emit progress results before the procedure's reply.
    statement.maintenance_result()?;
    read_scalar(statement)
}

fn read_scalar(statement: &Statement<'_>) -> io::Result<i64> {
    if !statement.fetch()? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let value = statement.integer(1)?.ok_or(io::ErrorKind::InvalidData)?;
    if statement.fetch()? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    statement.finish()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_requires_explicit_success_and_preserves_ambiguity() {
        assert_eq!(confirmation(Ok(1)), Outcome::Completed);
        assert_eq!(confirmation(Ok(0)), Outcome::Refused);
        assert_eq!(confirmation(Ok(2)), Outcome::Unconfirmed);
        assert_eq!(
            confirmation(Err(io::ErrorKind::Interrupted.into())),
            Outcome::Unconfirmed
        );
    }
}
