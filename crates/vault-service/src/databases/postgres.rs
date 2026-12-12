//! PostgreSQL transport for one approved database resource and session.

#[cfg(any(windows, test))]
pub mod config;

#[cfg(any(windows, test))]
pub mod provision;

#[cfg(windows)]
pub mod windows_credentials;

#[cfg(windows)]
pub(crate) mod session;

pub mod audit_archive;
pub mod backup;
mod endpoint;

use std::{future::Future, sync::Arc, time::Duration};

use native_tls::{Certificate, TlsConnector};
use postgres_native_tls::MakeTlsConnector;
use sha2::{Digest, Sha256};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_postgres::{
    Client, Config,
    config::{ChannelBinding, SslMode},
};
use vault_core::storage::{database_record as sealed, envelope::CollectionKey};
use vault_protocol::database::RecordId;

use crate::{
    auth::ledger,
    coordinator::{self, Coordinator, DatabaseAccess, DocumentTarget},
    sessions::ExecutionIdentity,
};

use super::sqlite::{Put, Record};

const CHECK_INTERVAL: Duration = Duration::from_millis(25);
const IO_DEADLINE: Duration = Duration::from_secs(3);

/// Trusted deployment parameters. The restricted connector never sees the
/// credential or chooses the database server, login, or trust anchor.
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub database: &'a str,
    pub user: &'a str,
    pub password: &'a [u8],
    pub trusted_ca_der: &'a [u8],
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Tls(native_tls::Error),
    Engine(tokio_postgres::Error),
    Ciphertext(sealed::Error),
    WrongBinding,
    InvalidInput,
    Conflict,
    Capacity,
    Audit(ledger::Error),
    Timeout,
    Unconfirmed,
}

pub struct Gateway<'a> {
    authority: Arc<Coordinator>,
    target: DocumentTarget,
    caller: ExecutionIdentity,
    key: &'a CollectionKey,
    audit: Option<&'a ledger::Ledger>,
    client: Client,
    driver: JoinHandle<()>,
}

impl<'a> Gateway<'a> {
    pub async fn connect(
        authority: Arc<Coordinator>,
        target: DocumentTarget,
        caller: ExecutionIdentity,
        key: &'a CollectionKey,
        endpoint: Endpoint<'_>,
    ) -> Result<Self, Error> {
        if key.identity().vault != target.vault || target.resource.0 == [0; 16] {
            return Err(Error::WrongBinding);
        }
        let check = || {
            authority
                .database_access(caller, target)
                .map(|_| ())
                .ok_or_else(denied)
        };
        check().map_err(Error::Authority)?;
        let (config, tls) = connection_config(endpoint)?;
        let (client, connection) = guarded(config.connect(tls), check).await?;
        drop(config);
        let watcher = Arc::clone(&authority);
        let driver = tokio::spawn(async move {
            tokio::select! {
                _ = connection => (),
                _ = wait_for_revocation(&watcher, caller, target) => (),
            }
        });
        let gateway = Self {
            authority: Arc::clone(&authority),
            target,
            caller,
            key,
            audit: None,
            client,
            driver,
        };
        let binding = guarded(
            gateway.client.query_opt(
                "SELECT resource, record_limit, history_limit FROM mexasafe.binding",
                &[],
            ),
            check,
        )
        .await?;
        let Some(binding) = binding else {
            return Err(Error::WrongBinding);
        };
        let resource: &[u8] = binding.try_get(0).map_err(Error::Engine)?;
        if resource != target.resource.0
            || binding.try_get::<_, i64>(1).map_err(Error::Engine)? <= 0
            || binding.try_get::<_, i64>(2).map_err(Error::Engine)? <= 0
        {
            return Err(Error::WrongBinding);
        }
        check().map_err(Error::Authority)?;
        Ok(gateway)
    }

    #[cfg(any(windows, test))]
    pub(super) fn with_audit(mut self, audit: &'a ledger::Ledger) -> Self {
        self.audit = Some(audit);
        self
    }

    fn admit(&self, operation: DatabaseAccess) -> Result<Option<ledger::DatabaseAdmission>, Error> {
        super::approval::admit(
            &self.authority,
            self.caller,
            self.target,
            operation,
            self.audit,
        )
        .map_err(|error| match error {
            ledger::Error::Authority(error) => Error::Authority(error),
            ledger::Error::AuditCapacity => Error::Capacity,
            error => Error::Audit(error),
        })
    }

    #[cfg(windows)]
    pub(crate) fn is_connected(&self) -> bool {
        !self.client.is_closed() && !self.driver.is_finished()
    }

    pub async fn read<T>(
        &self,
        record: RecordId,
        deliver: impl FnOnce(Option<Record<'_>>) -> T,
    ) -> Result<T, Error> {
        self.admit(DatabaseAccess::Read)?;
        if record.0 == [0; 16] {
            return Err(Error::InvalidInput);
        }
        let result = guarded(
            self.client.query_opt(
                "SELECT revision, substring(body for $2::int) FROM mexasafe.records WHERE id=$1",
                &[
                    &record.0.as_slice(),
                    &((sealed::MAX_SEALED_BYTES + 1) as i32),
                ],
            ),
            || {
                self.authority
                    .require_database(self.caller, self.target, DatabaseAccess::Read)
            },
        )
        .await;
        if result.is_err() {
            self.driver.abort();
        }
        let row = result?;
        let value = row
            .as_ref()
            .map(|row| {
                let revision = u64::try_from(row.try_get::<_, i64>(0).map_err(Error::Engine)?)
                    .map_err(|_| Error::InvalidInput)?;
                let body: &[u8] = row.try_get(1).map_err(Error::Engine)?;
                let context = sealed::Context {
                    resource: self.target.resource,
                    record,
                    revision,
                };
                let plaintext = sealed::open(self.key, context, body).map_err(Error::Ciphertext)?;
                Ok::<_, Error>((revision, plaintext))
            })
            .transpose()?;
        self.authority
            .deliver_database(self.caller, self.target, || {
                deliver(value.as_ref().map(|(revision, bytes)| Record {
                    revision: *revision,
                    value: bytes,
                }))
            })
            .map_err(Error::Authority)
    }

    pub async fn put(&mut self, change: Put<'_>) -> Result<u64, Error> {
        let admission = self.admit(DatabaseAccess::Write)?;
        let result = self.put_admitted(change).await;
        let outcome = match &result {
            Ok(_) => ledger::DatabaseWriteOutcome::Committed,
            Err(Error::Unconfirmed) => ledger::DatabaseWriteOutcome::Unconfirmed,
            Err(_) => ledger::DatabaseWriteOutcome::Rejected,
        };
        super::approval::finish_write(self.audit, self.target, admission, outcome);
        result
    }

    async fn put_admitted(&mut self, change: Put<'_>) -> Result<u64, Error> {
        let expected = i64::try_from(change.expected_revision).map_err(|_| Error::InvalidInput)?;
        let revision = expected.checked_add(1).ok_or(Error::InvalidInput)? as u64;
        let context = sealed::Context {
            resource: self.target.resource,
            record: change.id,
            revision,
        };
        let ciphertext =
            sealed::seal(self.key, context, change.value).map_err(Error::Ciphertext)?;
        let result = write_transaction(
            &mut self.client,
            &self.authority,
            self.caller,
            self.target,
            context,
            expected,
            &ciphertext,
        )
        .await;
        if result.is_err() && !matches!(result, Err(Error::Conflict | Error::Capacity)) {
            self.driver.abort();
        }
        result
    }
}

fn connection_config(endpoint: Endpoint<'_>) -> Result<(Config, MakeTlsConnector), Error> {
    if !valid_host(endpoint.host) || endpoint.port == 0 {
        return Err(Error::InvalidInput);
    }
    let root = Certificate::from_der(endpoint.trusted_ca_der).map_err(Error::Tls)?;
    let trust = TlsConnector::builder()
        .disable_built_in_roots(true)
        .add_root_certificate(root)
        .build()
        .map_err(Error::Tls)?;
    let mut config = Config::new();
    config.host(endpoint.host)
        .port(endpoint.port)
        .dbname(endpoint.database)
        .user(endpoint.user)
        .password(endpoint.password)
        .ssl_mode(SslMode::Require)
        .channel_binding(ChannelBinding::Require)
        .connect_timeout(IO_DEADLINE)
        .options("-c statement_timeout=2000 -c lock_timeout=1000 -c idle_in_transaction_session_timeout=2000");
    Ok((config, MakeTlsConnector::new(trust)))
}

fn destination_binding(host: &str, port: u16, database: &str, ca_der: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Mexasafe postgres destination v1");
    digest.update(port.to_le_bytes());
    digest.update(Sha256::digest(ca_der));
    for text in [host, database] {
        digest.update((text.len() as u64).to_le_bytes());
        digest.update(text.as_bytes());
    }
    digest.finalize().into()
}

impl Drop for Gateway<'_> {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn write_transaction(
    client: &mut Client,
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    context: sealed::Context,
    expected: i64,
    ciphertext: &[u8],
) -> Result<u64, Error> {
    let check = || authority.require_database(caller, target, DatabaseAccess::Write);
    let tx = guarded(client.transaction(), check).await?;
    let result = guarded(
        tx.query_one(
            "SELECT mexasafe.put_record($1,$2,$3,$4)",
            &[
                &context.resource.0.as_slice(),
                &context.record.0.as_slice(),
                &expected,
                &ciphertext,
            ],
        ),
        check,
    )
    .await;
    let result = match result {
        Err(Error::Engine(error)) if quota_reached(&error) => {
            guarded(tx.rollback(), check).await?;
            return Err(Error::Capacity);
        }
        result => result?,
    };
    match result.try_get::<_, Option<i64>>(0).map_err(Error::Engine)? {
        None => {
            guarded(tx.rollback(), check).await?;
            return Err(Error::Conflict);
        }
        Some(revision) if revision as u64 == context.revision => {}
        Some(_) => return Err(Error::WrongBinding),
    }

    // This is the final coordinator admission for the remote commit.
    // Network I/O takes place after releasing the coordinator lock.
    // A lost acknowledgment cannot establish whether PostgreSQL committed.
    check().map_err(Error::Authority)?;
    guarded(tx.commit(), check)
        .await
        .map_err(|_| Error::Unconfirmed)?;
    Ok(context.revision)
}

fn quota_reached(error: &tokio_postgres::Error) -> bool {
    error.code().is_some_and(|code| code.code() == "MX001")
}

async fn guarded<T>(
    operation: impl Future<Output = Result<T, tokio_postgres::Error>>,
    check: impl Fn() -> Result<(), coordinator::Error>,
) -> Result<T, Error> {
    check().map_err(Error::Authority)?;
    let cancelled = async {
        loop {
            sleep(CHECK_INTERVAL).await;
            if let Err(error) = check() {
                return Error::Authority(error);
            }
        }
    };
    tokio::select! {
        biased;
        error = cancelled => Err(error),
        result = timeout(IO_DEADLINE, operation) =>
            result.map_err(|_| Error::Timeout)?.map_err(Error::Engine),
    }
}

async fn wait_for_revocation(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
) {
    while authority.database_access(caller, target).is_some() {
        sleep(CHECK_INTERVAL).await;
    }
}

pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn denied() -> coordinator::Error {
    coordinator::Error::Denied(crate::sessions::Denied::Inactive)
}

#[cfg(test)]
mod tests;
