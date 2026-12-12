//! Fixed SQL Server gateway procedure calls and exact acknowledgments.

use std::io;

use vault_core::storage::{
    database_record::{self as sealed, Context},
    envelope::CollectionKey,
};
use vault_protocol::{ResourceId, database::RecordId};
use zeroize::Zeroizing;

use super::odbc::{Connection, Parameter, Statement};

const READ: &str = "EXEC mexasafe.read_record @record_id = ?";
const CREATE: &str = "SET NOCOUNT ON; DECLARE @r bigint;
    EXEC mexasafe.create_record @record_id = ?, @value = ?, @committed_revision = @r OUTPUT;
    SELECT @r;";
const UPDATE: &str = "SET NOCOUNT ON; DECLARE @r bigint;
    EXEC mexasafe.update_record @record_id = ?, @expected_revision = ?, @value = ?, @committed_revision = @r OUTPUT;
    SELECT @r;";
const DELETE: &str = "SET NOCOUNT ON; DECLARE @r bigint;
    EXEC mexasafe.delete_record @record_id = ?, @expected_revision = ?, @committed_revision = @r OUTPUT;
    SELECT @r;";
const RECORD_TIMEOUT: usize = 2;

pub(super) struct Record {
    pub revision: u64,
    pub value: Zeroizing<Vec<u8>>,
}

pub(super) enum Change<'a> {
    Create(&'a [u8]),
    Update { expected: u64, value: &'a [u8] },
    Delete { expected: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Write {
    Committed(u64),
    Conflict,
    Rejected,
    Unconfirmed,
}

pub(super) fn read(
    connection: &mut Connection,
    key: &CollectionKey,
    resource: ResourceId,
    record: RecordId,
    current: impl Fn() -> io::Result<()> + Sync,
) -> io::Result<Option<Record>> {
    connection.execute(
        READ,
        &[Parameter::Bytes(&record.0)],
        RECORD_TIMEOUT,
        current,
        |statement| {
            statement.columns(2)?;
            if !statement.fetch()? {
                statement.finish()?;
                return Ok(None);
            }
            let revision = statement
                .integer(1)?
                .and_then(|n| u64::try_from(n).ok())
                .filter(|&n| n != 0)
                .ok_or(io::ErrorKind::InvalidData)?;
            let ciphertext = statement.bytes::<{ sealed::MAX_SEALED_BYTES }>(2)?;
            if statement.fetch()? {
                return Err(io::ErrorKind::InvalidData.into());
            }
            statement.finish()?;
            let context = Context {
                resource,
                record,
                revision,
            };
            let value =
                sealed::open(key, context, &ciphertext).map_err(|_| io::ErrorKind::InvalidData)?;
            Ok(Some(Record { revision, value }))
        },
    )
}

pub(super) fn write(
    connection: &mut Connection,
    key: &CollectionKey,
    resource: ResourceId,
    record: RecordId,
    change: Change<'_>,
    current: impl Fn() -> io::Result<()> + Sync,
) -> Write {
    if record.0 == [0; 16] || current().is_err() {
        return Write::Rejected;
    }
    let (sql, expected, value) = match change {
        Change::Create(value) => (CREATE, 0, Some(value)),
        Change::Update { expected, value } if valid_expected(expected) => {
            (UPDATE, expected, Some(value))
        }
        Change::Delete { expected } if valid_expected(expected) => (DELETE, expected, None),
        _ => return Write::Rejected,
    };
    let revision = expected + 1;
    let context = Context {
        resource,
        record,
        revision,
    };
    let ciphertext = match value
        .map(|value| sealed::seal(key, context, value))
        .transpose()
    {
        Ok(value) => value,
        Err(_) => return Write::Rejected,
    };
    let expected = expected as i64;
    let mut parameters = vec![Parameter::Bytes(&record.0)];
    if expected != 0 {
        parameters.push(Parameter::Integer(&expected));
    }
    if let Some(bytes) = &ciphertext {
        parameters.push(Parameter::Bytes(bytes));
    }
    let reply = connection.execute(
        sql,
        &parameters,
        RECORD_TIMEOUT,
        current,
        committed_revision,
    );
    confirmation(reply, revision)
}

fn valid_expected(revision: u64) -> bool {
    (1..i64::MAX as u64).contains(&revision)
}

fn committed_revision(statement: &Statement<'_>) -> io::Result<Option<i64>> {
    statement.columns(1)?;
    if !statement.fetch()? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let result = statement.integer(1)?;
    if statement.fetch()? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    statement.finish()?;
    Ok(result)
}

fn confirmation(reply: io::Result<Option<i64>>, expected_revision: u64) -> Write {
    match reply {
        Ok(Some(revision)) if u64::try_from(revision) == Ok(expected_revision) => {
            Write::Committed(expected_revision)
        }
        Ok(None) => Write::Conflict,
        _ => Write::Unconfirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_server_revision_confirms_the_write() {
        assert_eq!(confirmation(Ok(Some(4)), 4), Write::Committed(4));
        assert_eq!(confirmation(Ok(None), 4), Write::Conflict);
        assert_eq!(confirmation(Ok(Some(5)), 4), Write::Unconfirmed);
        assert_eq!(confirmation(Ok(Some(-1)), 4), Write::Unconfirmed);
        assert_eq!(
            confirmation(Err(io::ErrorKind::TimedOut.into()), 4),
            Write::Unconfirmed
        );
        assert_eq!(
            confirmation(Err(io::ErrorKind::PermissionDenied.into()), 4),
            Write::Unconfirmed
        );
    }
}
