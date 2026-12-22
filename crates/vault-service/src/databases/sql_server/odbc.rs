//! Service-only Microsoft ODBC Driver 18 transport.

use std::{
    ffi::c_void,
    io,
    marker::PhantomData,
    ptr::{NonNull, null_mut},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use zeroize::Zeroizing;

const ENV: i16 = 1;
const DBC: i16 = 2;
const STMT: i16 = 3;
const OK: i16 = 0;
const OK_WITH_INFO: i16 = 1;
const NO_DATA: i16 = 100;
const NULL_DATA: isize = -1;
const INPUT: i16 = 1;
const C_BINARY: i16 = -2;
const C_SBIGINT: i16 = -25;
const VARBINARY: i16 = -3;
const BIGINT: i16 = -5;
const ATTR_ODBC_VERSION: i32 = 200;
const VERSION_3_80: usize = 380;
const ATTR_LOGIN_TIMEOUT: i32 = 103;
const ATTR_AUTOCOMMIT: i32 = 102;
const AUTOCOMMIT_ON: usize = 1;
const ATTR_QUERY_TIMEOUT: i32 = 0;
const DRIVER_NOPROMPT: u16 = 0;
const LOGIN_TIMEOUT: usize = 3;
const MAX_MAINTENANCE_RESULTS: usize = 256;
// Native backup or restore completion, VERIFYONLY, and pages processed.
const MAINTENANCE_INFORMATION: &[i32] = &[3014, 3262, 4035];

type Raw = *mut c_void;

#[link(name = "odbc32")]
unsafe extern "system" {
    fn SQLAllocHandle(kind: i16, parent: Raw, output: *mut Raw) -> i16;
    fn SQLFreeHandle(kind: i16, handle: Raw) -> i16;
    fn SQLSetEnvAttr(env: Raw, attribute: i32, value: Raw, length: i32) -> i16;
    fn SQLSetConnectAttrW(connection: Raw, attribute: i32, value: Raw, length: i32) -> i16;
    fn SQLDriverConnectW(
        connection: Raw,
        window: Raw,
        input: *const u16,
        length: i16,
        output: *mut u16,
        capacity: i16,
        written: *mut i16,
        mode: u16,
    ) -> i16;
    fn SQLGetDiagRecW(
        kind: i16,
        handle: Raw,
        record: i16,
        state: *mut u16,
        native: *mut i32,
        message: *mut u16,
        capacity: i16,
        length: *mut i16,
    ) -> i16;
    fn SQLDisconnect(handle: Raw) -> i16;
    fn SQLCancelHandle(kind: i16, handle: Raw) -> i16;
    fn SQLSetStmtAttrW(statement: Raw, attribute: i32, value: Raw, length: i32) -> i16;
    fn SQLBindParameter(
        statement: Raw,
        parameter: u16,
        direction: i16,
        c_type: i16,
        data_type: i16,
        size: usize,
        digits: i16,
        value: Raw,
        byte_length: isize,
        indicator: *mut isize,
    ) -> i16;
    fn SQLExecDirectW(statement: Raw, text: *const u16, length: i32) -> i16;
    fn SQLNumResultCols(statement: Raw, columns: *mut i16) -> i16;
    fn SQLFetch(statement: Raw) -> i16;
    fn SQLGetData(
        statement: Raw,
        column: u16,
        kind: i16,
        output: Raw,
        capacity: isize,
        indicator: *mut isize,
    ) -> i16;
    fn SQLMoreResults(statement: Raw) -> i16;
}

pub(super) struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub database: &'a str,
    pub user: &'a str,
    pub password: &'a str,
}

pub(super) enum Parameter<'a> {
    Bytes(&'a [u8]),
    Integer(&'a i64),
}

struct Handle<const KIND: i16>(NonNull<c_void>);

impl<const KIND: i16> Handle<KIND> {
    fn allocate(parent: Raw) -> io::Result<Self> {
        let mut handle = null_mut();
        // SAFETY: parent is a live ODBC handle of the matching kind, or null for ENV.
        check(unsafe { SQLAllocHandle(KIND, parent, &mut handle) })?;
        NonNull::new(handle).map(Self).ok_or_else(invalid_data)
    }

    fn raw(&self) -> Raw {
        self.0.as_ptr()
    }
}

impl<const KIND: i16> Drop for Handle<KIND> {
    fn drop(&mut self) {
        // SAFETY: this handle was allocated by ODBC and is exclusively owned.
        unsafe {
            SQLFreeHandle(KIND, self.raw());
        }
    }
}

pub(super) struct Connection {
    handle: Handle<DBC>,
    _environment: Handle<ENV>,
    #[cfg(test)]
    pub(super) fixture_session: Option<vault_protocol::SessionId>,
}

impl Connection {
    pub(super) fn open(endpoint: Endpoint<'_>) -> io::Result<Self> {
        let input = connection_string(endpoint)?;
        let mut wide = Zeroizing::new(Vec::with_capacity(input.encode_utf16().count()));
        wide.extend(input.encode_utf16());
        let input = wide;
        let length = i16::try_from(input.len()).map_err(|_| invalid_input())?;
        let environment = Handle::<ENV>::allocate(null_mut())?;
        // SAFETY: the attribute takes an integer value encoded in the pointer-sized slot.
        check(unsafe {
            SQLSetEnvAttr(environment.raw(), ATTR_ODBC_VERSION, VERSION_3_80 as Raw, 0)
        })?;
        let handle = Handle::<DBC>::allocate(environment.raw())?;
        // SAFETY: no window, interactive consent, or output connection string is supplied.
        // The input remains valid for the call and is zeroized when dropped.
        unsafe {
            check(SQLSetConnectAttrW(
                handle.raw(),
                ATTR_LOGIN_TIMEOUT,
                LOGIN_TIMEOUT as Raw,
                0,
            ))?;
            let connected = SQLDriverConnectW(
                handle.raw(),
                null_mut(),
                input.as_ptr(),
                length,
                null_mut(),
                0,
                null_mut(),
                DRIVER_NOPROMPT,
            );
            if connected == OK_WITH_INFO {
                if let Err(error) = check_information(DBC, handle.raw(), &[5701, 5703]) {
                    SQLDisconnect(handle.raw());
                    return Err(error);
                }
            } else {
                check(connected)?;
            }
        }
        let connection = Self {
            handle,
            _environment: environment,
            #[cfg(test)]
            fixture_session: None,
        };
        // SAFETY: the open connection exclusively belongs to this service transaction.
        check(unsafe {
            SQLSetConnectAttrW(
                connection.handle.raw(),
                ATTR_AUTOCOMMIT,
                AUTOCOMMIT_ON as Raw,
                0,
            )
        })?;
        Ok(connection)
    }

    pub(super) fn execute<T>(
        &mut self,
        fixed_sql: &str,
        parameters: &[Parameter<'_>],
        timeout_seconds: usize,
        current: impl Fn() -> io::Result<()> + Sync,
        read: impl FnOnce(&Statement<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let text: Vec<_> = fixed_sql.encode_utf16().collect();
        let length = i32::try_from(text.len()).map_err(|_| invalid_input())?;
        let mut indicators: Vec<_> = parameters.iter().map(Parameter::length).collect();
        let statement = Statement::new(self, timeout_seconds)?;
        for (index, (parameter, indicator)) in parameters.iter().zip(&mut indicators).enumerate() {
            let position = u16::try_from(index + 1).map_err(|_| invalid_input())?;
            statement.bind(position, parameter, indicator)?;
        }
        let result = thread::scope(|scope| -> io::Result<T> {
            let (done, keep_watch) = mpsc::channel::<()>();
            let raw = statement.handle.raw() as usize;
            let guard = &current;
            thread::Builder::new()
                .name("mexasafe-sql-cancel".to_owned())
                .spawn_scoped(scope, move || {
                    while keep_watch.recv_timeout(Duration::from_millis(20))
                        == Err(RecvTimeoutError::Timeout)
                    {
                        if guard().is_err() {
                            // SAFETY: ODBC permits cancellation from another thread.
                            // This worker joins before the statement handle is freed.
                            unsafe {
                                SQLCancelHandle(STMT, raw as Raw);
                            }
                        }
                    }
                })?;
            current()?;
            // SAFETY: input buffers and parameter metadata outlive this execution.
            let status = unsafe { SQLExecDirectW(statement.handle.raw(), text.as_ptr(), length) };
            #[cfg(test)]
            statement.trace_execution(status);
            if status == OK_WITH_INFO {
                check_information(STMT, statement.handle.raw(), MAINTENANCE_INFORMATION)?;
            } else {
                check(status)?;
            }
            current()?;
            let result = read(&statement)?;
            drop(done);
            Ok(result)
        })?;
        current()?;
        Ok(result)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: no statement can outlive its connection.
        unsafe {
            SQLDisconnect(self.handle.raw());
        }
    }
}

impl Parameter<'_> {
    fn length(&self) -> isize {
        match self {
            Self::Bytes(bytes) => bytes.len() as isize,
            Self::Integer(_) => size_of::<i64>() as isize,
        }
    }
}

pub(super) struct Statement<'a> {
    handle: Handle<STMT>,
    _connection: PhantomData<&'a mut Connection>,
    #[cfg(test)]
    fixture_session: Option<vault_protocol::SessionId>,
}

impl<'a> Statement<'a> {
    fn new(connection: &'a mut Connection, seconds: usize) -> io::Result<Self> {
        if seconds == 0 {
            return Err(invalid_input());
        }
        let handle = Handle::<STMT>::allocate(connection.handle.raw())?;
        // SAFETY: the attribute takes an integer value; this statement is private.
        check(unsafe { SQLSetStmtAttrW(handle.raw(), ATTR_QUERY_TIMEOUT, seconds as Raw, 0) })?;
        Ok(Self {
            handle,
            _connection: PhantomData,
            #[cfg(test)]
            fixture_session: connection.fixture_session,
        })
    }

    fn bind(&self, position: u16, parameter: &Parameter<'_>, length: &mut isize) -> io::Result<()> {
        let (c_type, data_type, size, pointer) = match parameter {
            Parameter::Bytes(bytes) => (
                C_BINARY,
                VARBINARY,
                bytes.len(),
                bytes.as_ptr().cast::<c_void>(),
            ),
            Parameter::Integer(number) => {
                (C_SBIGINT, BIGINT, 19, std::ptr::from_ref(*number).cast())
            }
        };
        // SAFETY: direction is input-only and all input buffers and indicator slots
        // remain live until the statement has finished and is freed.
        check(unsafe {
            SQLBindParameter(
                self.handle.raw(),
                position,
                INPUT,
                c_type,
                data_type,
                size,
                0,
                pointer.cast_mut(),
                *length,
                length,
            )
        })
    }

    fn column_count(&self) -> io::Result<i16> {
        let mut count = 0;
        // SAFETY: count is writable for the synchronous call.
        let status = unsafe { SQLNumResultCols(self.handle.raw(), &mut count) };
        #[cfg(test)]
        self.trace("sql-odbc-columns", status, i32::from(count));
        check(status)?;
        Ok(count)
    }

    pub(super) fn columns(&self, expected: i16) -> io::Result<()> {
        if self.column_count()? == expected {
            Ok(())
        } else {
            Err(invalid_data())
        }
    }

    pub(super) fn maintenance_result(&self) -> io::Result<()> {
        seek_maintenance_scalar(
            || self.column_count(),
            || {
                // SAFETY: the live statement belongs to this operation.
                let status = unsafe { SQLMoreResults(self.handle.raw()) };
                #[cfg(test)]
                self.trace("sql-odbc-more-results", status, 0);
                if status == OK_WITH_INFO {
                    check_information(STMT, self.handle.raw(), MAINTENANCE_INFORMATION)
                } else {
                    check(status)
                }
            },
        )
    }

    #[cfg(test)]
    fn trace_execution(&self, status: i16) {
        self.trace("sql-odbc-execute", status, 0);
        if status == OK || self.fixture_session.is_none() {
            return;
        }
        for index in 1..=8 {
            let mut state = [0u16; 6];
            let mut native = 0;
            // SAFETY: ODBC writes the SQLSTATE and integer code into live buffers.
            // Deliberately omit driver prose and statement data.
            let result = unsafe {
                SQLGetDiagRecW(
                    STMT,
                    self.handle.raw(),
                    index,
                    state.as_mut_ptr(),
                    &mut native,
                    null_mut(),
                    0,
                    null_mut(),
                )
            };
            if result == NO_DATA {
                break;
            }
            self.trace("sql-odbc-diagnostic", result, native);
        }
    }

    #[cfg(test)]
    fn trace(&self, stage: &str, status: i16, detail: i32) {
        if let Some(session) = self.fixture_session {
            crate::host::record_sql_fixture_stage(session, &format!("{stage}-{status}-{detail}"));
        }
    }

    pub(super) fn fetch(&self) -> io::Result<bool> {
        // SAFETY: this is a live statement with no concurrent users.
        found(unsafe { SQLFetch(self.handle.raw()) })
    }

    pub(super) fn finish(&self) -> io::Result<()> {
        // SAFETY: the still-live statement belongs to this operation.
        match unsafe { SQLMoreResults(self.handle.raw()) } {
            NO_DATA => Ok(()),
            _ => Err(invalid_data()),
        }
    }

    pub(super) fn integer(&self, column: u16) -> io::Result<Option<i64>> {
        let mut number = 0i64;
        let mut indicator = 0;
        // SAFETY: the output is a writable i64 and the indicator is a separate writable SQLLEN.
        check(unsafe {
            SQLGetData(
                self.handle.raw(),
                column,
                C_SBIGINT,
                std::ptr::from_mut(&mut number).cast(),
                size_of::<i64>() as isize,
                &mut indicator,
            )
        })?;
        match indicator {
            NULL_DATA => Ok(None),
            8 => Ok(Some(number)),
            _ => Err(invalid_data()),
        }
    }

    pub(super) fn bytes<const MAX: usize>(&self, column: u16) -> io::Result<Vec<u8>> {
        let mut data = [0u8; MAX];
        let mut indicator = 0;
        // SAFETY: the output buffer and the length indicator are both writable.
        check(unsafe {
            SQLGetData(
                self.handle.raw(),
                column,
                C_BINARY,
                data.as_mut_ptr().cast(),
                MAX as isize,
                &mut indicator,
            )
        })?;
        let used = usize::try_from(indicator).map_err(|_| invalid_data())?;
        data.get(..used)
            .map(<[u8]>::to_vec)
            .ok_or_else(invalid_data)
    }
}

fn seek_maintenance_scalar(
    mut columns: impl FnMut() -> io::Result<i16>,
    mut next: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    for _ in 0..MAX_MAINTENANCE_RESULTS {
        match columns()? {
            1 => return Ok(()),
            0 => next()?,
            _ => return Err(invalid_data()),
        }
    }
    Err(invalid_data())
}

fn check_information(kind: i16, handle: Raw, permitted: &[i32]) -> io::Result<()> {
    let ordinary = [
        u16::from(b'0'),
        u16::from(b'1'),
        u16::from(b'0'),
        u16::from(b'0'),
        u16::from(b'0'),
        0,
    ];
    for index in 1..=8 {
        let mut state = [0u16; 6];
        let mut native = 0;
        // SAFETY: ODBC can write six SQLSTATE units and one native code. We do
        // not request diagnostic prose, which could contain credential material.
        let result = unsafe {
            SQLGetDiagRecW(
                kind,
                handle,
                index,
                state.as_mut_ptr(),
                &mut native,
                null_mut(),
                0,
                null_mut(),
            )
        };
        match result {
            NO_DATA if index > 1 => return Ok(()),
            OK | OK_WITH_INFO if state == ordinary && permitted.contains(&native) => {}
            _ => return Err(invalid_data()),
        }
    }
    Err(invalid_data())
}

fn found(status: i16) -> io::Result<bool> {
    match status {
        OK => Ok(true),
        NO_DATA => Ok(false),
        _ => Err(io::Error::other(format!("SQL Server ODBC return {status}"))),
    }
}

fn check(status: i16) -> io::Result<()> {
    if status == OK {
        Ok(())
    } else {
        Err(io::Error::other(format!("SQL Server ODBC return {status}")))
    }
}

fn connection_string(endpoint: Endpoint<'_>) -> io::Result<Zeroizing<String>> {
    use std::fmt::Write;
    let Endpoint {
        host,
        port,
        database,
        user,
        password,
    } = endpoint;
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        || port == 0
        || database.is_empty()
        || user.is_empty()
        || password.is_empty()
        || [database, user, password]
            .iter()
            .any(|value| value.chars().any(char::is_control))
    {
        return Err(invalid_input());
    }
    // Reserve room for every escaped byte before appending credentials so the
    // password does not pass through a reallocated string buffer.
    let capacity = 160 + host.len() + 2 * (database.len() + user.len() + password.len());
    let mut value = Zeroizing::new(String::with_capacity(capacity));
    write!(value, "Driver={{ODBC Driver 18 for SQL Server}};Server=tcp:{host},{port};Encrypt=Strict;ConnectRetryCount=0;MARS_Connection=No;")
        .map_err(|_| invalid_input())?;
    for (name, item) in [("Database", database), ("UID", user), ("PWD", password)] {
        value.push_str(name);
        value.push_str("={");
        for character in item.chars() {
            if character == '}' {
                value.push('}');
            }
            value.push(character);
        }
        value.push_str("};");
    }
    Ok(value)
}

fn invalid_data() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn invalid_input() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_advances_from_progress_to_the_scalar() {
        let mut counts = [0, 0, 1].into_iter();
        let mut advances = 0;
        seek_maintenance_scalar(
            || Ok(counts.next().unwrap()),
            || {
                advances += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(advances, 2);
    }

    #[test]
    fn maintenance_refuses_missing_or_unexpected_results() {
        assert!(seek_maintenance_scalar(|| Ok(2), || panic!("unexpected result")).is_err());
        assert!(seek_maintenance_scalar(|| Ok(0), || check(NO_DATA)).is_err());
        assert!(seek_maintenance_scalar(|| Ok(0), || Ok(())).is_err());
    }

    #[test]
    fn connection_string_requires_strict_tls_and_cannot_add_driver_options() {
        let endpoint = Endpoint {
            host: "sql.lab.invalid",
            port: 1433,
            database: "mexasafe",
            user: "gateway",
            password: "x};Encrypt=optional",
        };
        let value = connection_string(endpoint).unwrap();
        assert!(value.contains(";Encrypt=Strict;"));
        assert!(value.ends_with(";PWD={x}};Encrypt=optional};"));
        let invalid = Endpoint {
            host: "sql.lab.invalid;Encrypt=optional",
            port: 1433,
            database: "mexasafe",
            user: "gateway",
            password: "synthetic",
        };
        assert!(connection_string(invalid).is_err());
    }
}
