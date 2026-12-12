//! Commit a verified encrypted audit segment to independent PostgreSQL custody.

use std::{path::Path, time::Duration};

use tokio::time::timeout;
use vault_protocol::VaultId;

use crate::auth::ledger::{AuditArchive, Ledger};

use super::{Endpoint, Error, connection_config, destination_binding};

const TRANSFER_DEADLINE: Duration = Duration::from_secs(15);

/// The caller supplies the protected endpoint for the independent archive
/// service and a staged segment from this ledger. Keep the staged segment
/// available for retry if the remote commit or local acknowledgment is uncertain.
pub async fn deliver(
    endpoint: Endpoint<'_>,
    vault: VaultId,
    ledger: &Ledger,
    path: &Path,
    receipt: AuditArchive,
) -> Result<(), Error> {
    let body = ledger
        .verified_database_audit_archive(path, receipt)
        .map_err(Error::Audit)?;
    upload(endpoint, vault, &body, receipt).await?;
    ledger
        .acknowledge_database_audit_archive(path, receipt)
        .map_err(Error::Audit)
}

/// Commit one bounded batch. A lost connection or service restart leaves the
/// same authenticated checkpoint available to the next attempt.
pub async fn deliver_pending(
    endpoint: Endpoint<'_>,
    vault: VaultId,
    ledger: &Ledger,
) -> Result<bool, Error> {
    let receiver = destination_binding(
        endpoint.host,
        endpoint.port,
        endpoint.database,
        endpoint.trusted_ca_der,
    );
    let Some(pending) = ledger
        .prepare_managed_audit(receiver)
        .map_err(Error::Audit)?
    else {
        return Ok(false);
    };
    upload(endpoint, vault, &pending.body, pending.receipt).await?;
    ledger
        .acknowledge_managed_audit(receiver, pending.receipt)
        .map_err(Error::Audit)?;
    Ok(true)
}

pub(super) async fn upload(
    endpoint: Endpoint<'_>,
    vault: VaultId,
    body: &[u8],
    receipt: AuditArchive,
) -> Result<(), Error> {
    let (config, tls) = connection_config(endpoint)?;
    let (mut client, connection) = timeout(TRANSFER_DEADLINE, config.connect(tls))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Engine)?;
    let driver = tokio::spawn(connection);
    let outcome = timeout(TRANSFER_DEADLINE, async {
        let tx = client.transaction().await.map_err(Error::Engine)?;
        tx.batch_execute("SET LOCAL synchronous_commit = on")
            .await
            .map_err(Error::Engine)?;
        let durable: bool = tx
            .query_one("SELECT current_setting('fsync') = 'on'", &[])
            .await
            .map_err(Error::Engine)?
            .try_get(0)
            .map_err(Error::Engine)?;
        if !durable {
            return Err(Error::Unconfirmed);
        }
        let checksum: Vec<u8> = tx
            .query_one(
                "SELECT mexasafe_audit.append_segment($1, $2, $3)",
                &[&&vault.0[..], &body, &&receipt.sha256[..]],
            )
            .await
            .map_err(Error::Engine)?
            .try_get(0)
            .map_err(Error::Engine)?;
        if checksum != receipt.sha256 {
            return Err(Error::Unconfirmed);
        }
        tx.commit().await.map_err(|_| Error::Unconfirmed)
    })
    .await;
    driver.abort();
    outcome.map_err(|_| Error::Unconfirmed)?
}
