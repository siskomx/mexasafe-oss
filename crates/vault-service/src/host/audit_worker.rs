//! Run managed audit delivery outside the Windows service control loop.

use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use tokio::sync::oneshot;
use vault_protocol::{VaultId, broker::activity::DeliveryStatus};

use crate::{
    audit_health::{Failure, Health},
    auth::ledger::windows_key,
    databases::postgres::{
        self, audit_archive, config::ConfiguredAuditReceiver, windows_credentials,
    },
    installed_policy::AuditTlsReceiver,
    ipc::windows::service_user_sid,
    managed_audit::{self, Destination, StopDelivery, TransferError},
    windows_security::pin_service_directory,
};

pub(super) mod lifecycle;

const DRAIN_INTERVAL: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_secs(10);
const DELIVERY_STATUS_MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct DeliveryHealth(Arc<Mutex<BTreeMap<VaultId, Option<Observation>>>>);

type Observation = (Instant, DeliveryStatus);

impl DeliveryHealth {
    pub(super) fn new(targets: &[Target]) -> Self {
        Self(Arc::new(Mutex::new(
            targets.iter().map(|target| (target.vault, None)).collect(),
        )))
    }

    pub(super) fn status(&self, vault: VaultId, now: Instant) -> DeliveryStatus {
        let Ok(entries) = self.0.lock() else {
            return DeliveryStatus::Unconfirmed;
        };
        match entries.get(&vault) {
            None => DeliveryStatus::NotConfigured,
            Some(Some((observed, status)))
                if now.saturating_duration_since(*observed) <= DELIVERY_STATUS_MAX_AGE =>
            {
                *status
            }
            _ => DeliveryStatus::Unconfirmed,
        }
    }

    fn record(&self, vault: VaultId, now: Instant, outcome: Result<bool, Failure>) {
        if let Ok(mut entries) = self.0.lock()
            && let Some(entry) = entries.get_mut(&vault)
        {
            let status = match outcome {
                Ok(true) => DeliveryStatus::Delivered,
                Ok(false) => DeliveryStatus::Idle,
                Err(_) => DeliveryStatus::Degraded,
            };
            *entry = Some((now, status));
        }
    }
}

pub(super) struct Target {
    pub vault: VaultId,
    pub ledger: PathBuf,
    pub receiver: Receiver,
}

impl Target {
    pub(super) fn policy_binding(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut digest = Sha256::new();
        digest.update(b"Mexasafe managed audit review v1\0");
        match &self.receiver {
            Receiver::Legacy(receiver) => {
                digest.update([1]);
                digest.update(receiver.credential_context(self.vault));
            }
            Receiver::Tls(receiver) => {
                digest.update([2]);
                digest.update(receiver.address.to_string().as_bytes());
                digest.update([0]);
                digest.update(receiver.name.as_bytes());
                digest.update([0]);
                digest.update(receiver.leaf);
                digest.update(Sha256::digest(&receiver.ca));
            }
        }
        digest.finalize().into()
    }
}

pub(super) enum Receiver {
    Legacy(ConfiguredAuditReceiver),
    Tls(AuditTlsReceiver),
}

pub(super) struct Worker {
    stop: Option<oneshot::Sender<()>>,
    stop_delivery: Arc<StopDelivery>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(
        targets: Vec<Target>,
        observations: DeliveryHealth,
    ) -> io::Result<Option<Self>> {
        if targets.is_empty() {
            return Ok(None);
        }
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop, cancelled) = oneshot::channel();
        let stop_delivery = Arc::new(StopDelivery::default());
        let delivery = Arc::clone(&stop_delivery);
        let thread = thread::Builder::new()
            .name("mexasafe-audit-delivery".into())
            .spawn(move || {
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancelled => (),
                        _ = run(&targets, &owner, &delivery, &observations) => (),
                    }
                });
                runtime.shutdown_timeout(Duration::ZERO);
            })?;
        Ok(Some(Self {
            stop: Some(stop),
            stop_delivery,
            thread: Some(thread),
        }))
    }

    pub(super) fn require_running(&self) -> io::Result<()> {
        if self.thread.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(io::Error::other("audit delivery worker stopped"));
        }
        Ok(())
    }

    pub(super) fn request_stop(&mut self) {
        self.stop_delivery.request_stop();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(super) fn shutdown(mut self, deadline: Instant) -> io::Result<()> {
        self.request_stop();
        let task = self
            .thread
            .take()
            .ok_or_else(|| io::Error::other("audit delivery worker is absent"))?;
        while !task.is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        task.join()
            .map_err(|_| io::Error::other("audit delivery worker failed"))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.request_stop();
    }
}

async fn run(targets: &[Target], owner: &str, stop: &StopDelivery, observations: &DeliveryHealth) {
    let mut health: Vec<_> = targets.iter().map(|_| Health::default()).collect();
    loop {
        let mut progress = false;
        for (target, health) in targets.iter().zip(&mut health) {
            let outcome = deliver(target, owner, stop).await;
            if stop.stopped() {
                return;
            }
            observations.record(target.vault, Instant::now(), outcome);
            progress |= outcome == Ok(true);
            health.observe(outcome, |notice| {
                super::publish_audit_notice(target.vault, notice)
            });
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(if progress {
            DRAIN_INTERVAL
        } else {
            POLL_INTERVAL
        })
        .await;
    }
}

async fn deliver(target: &Target, owner: &str, stop: &StopDelivery) -> Result<bool, Failure> {
    let _directory = pin_service_directory(&target.ledger, owner).map_err(|_| Failure::Ledger)?;
    let ledger = windows_key::open(&target.ledger, target.vault).map_err(|_| Failure::Ledger)?;
    let receiver = match &target.receiver {
        Receiver::Legacy(receiver) => receiver,
        Receiver::Tls(receiver) => {
            let token = managed_audit::windows_credentials::load(receiver, target.vault, owner)
                .map_err(|_| Failure::Credential)?;
            let destination = Destination::new(
                receiver.address,
                receiver.name.clone(),
                &receiver.ca,
                receiver.leaf,
                token,
            )
            .map_err(|_| Failure::Receiver)?;
            return destination
                .deliver_interruptible(&ledger, stop)
                .map_err(|error| match error {
                    TransferError::Journal(_) => Failure::Journal,
                    TransferError::Unconfirmed => Failure::CommitUnconfirmed,
                    _ => Failure::Receiver,
                });
        }
    };
    let login =
        windows_credentials::load_audit(receiver, target.vault).map_err(|_| Failure::Credential)?;
    audit_archive::deliver_pending(login.endpoint(), target.vault, &ledger)
        .await
        .map_err(|error| match error {
            postgres::Error::Audit(_) => Failure::Journal,
            postgres::Error::Unconfirmed => Failure::CommitUnconfirmed,
            _ => Failure::Receiver,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_audit_policy_binding_tracks_the_tls_destination_and_trust_pins() {
        let target = |address: &str, name: &str, leaf, ca| Target {
            vault: VaultId([1; 16]),
            ledger: PathBuf::new(),
            receiver: Receiver::Tls(AuditTlsReceiver {
                address: address.parse().unwrap(),
                name: name.to_owned(),
                leaf: [leaf; 32],
                ca: vec![ca],
                credential_directory: PathBuf::new(),
                import_source: None,
            }),
        };
        let first = target("192.0.2.1:443", "audit.example.invalid", 2, 3).policy_binding();
        for changed in [
            target("192.0.2.1:444", "audit.example.invalid", 2, 3),
            target("192.0.2.1:443", "other.example.invalid", 2, 3),
            target("192.0.2.1:443", "audit.example.invalid", 4, 3),
            target("192.0.2.1:443", "audit.example.invalid", 2, 4),
        ] {
            assert_ne!(changed.policy_binding(), first);
        }
    }

    #[test]
    fn delivery_status_is_vault_scoped_and_expires() {
        let vault = VaultId([1; 16]);
        let other = VaultId([2; 16]);
        let health = DeliveryHealth(Arc::new(Mutex::new(BTreeMap::from([(vault, None)]))));
        let now = Instant::now();
        assert_eq!(health.status(vault, now), DeliveryStatus::Unconfirmed);
        health.record(vault, now, Ok(true));
        assert_eq!(health.status(vault, now), DeliveryStatus::Delivered);
        assert_eq!(health.status(other, now), DeliveryStatus::NotConfigured);
        assert_eq!(
            health.status(
                vault,
                now + DELIVERY_STATUS_MAX_AGE + Duration::from_secs(1)
            ),
            DeliveryStatus::Unconfirmed
        );
        health.record(vault, now, Ok(false));
        assert_eq!(health.status(vault, now), DeliveryStatus::Idle);
        health.record(vault, now, Err(Failure::Receiver));
        assert_eq!(health.status(vault, now), DeliveryStatus::Degraded);
    }
}
