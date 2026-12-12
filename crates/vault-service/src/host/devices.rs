//! Bound native device work and keep it off the service control loop.

use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::VaultId;

use crate::{
    auth::presence::{
        Error as PresenceError, Monitor,
        windows::{DeviceWatch, Error as WatchError},
    },
    coordinator::Coordinator,
};

pub use crate::auth::presence::windows::QualifiedAssociation;

#[derive(Clone)]
pub struct AssociationSender(SyncSender<Candidate>);

struct Candidate {
    association: Box<QualifiedAssociation>,
    publication: Option<Publication>,
}

pub(super) struct Publication {
    pub cancelled: Arc<AtomicBool>,
    pub result: Sender<bool>,
}

impl AssociationSender {
    /// The trusted adapter must establish this exact credential-to-device
    /// association. A queued association still requires native registration.
    pub fn try_associate(
        &self,
        association: QualifiedAssociation,
    ) -> Result<(), TrySendError<Box<QualifiedAssociation>>> {
        self.0
            .try_send(Candidate {
                association: Box::new(association),
                publication: None,
            })
            .map_err(|error| match error {
                TrySendError::Full(candidate) => TrySendError::Full(candidate.association),
                TrySendError::Disconnected(candidate) => {
                    TrySendError::Disconnected(candidate.association)
                }
            })
    }

    pub(super) fn submit(
        &self,
        association: QualifiedAssociation,
        publication: Publication,
    ) -> bool {
        self.0
            .try_send(Candidate {
                association: Box::new(association),
                publication: Some(publication),
            })
            .is_ok()
    }
}

pub struct Configuration {
    monitor: Arc<Mutex<Monitor>>,
    associations: Receiver<Candidate>,
    interval: Duration,
    capacity: usize,
}

impl Configuration {
    /// Set policy from qualification measurements. The broker's observer
    /// must use the monitor returned by monitor().
    pub fn new(
        capacity: usize,
        lease_ms: u64,
        interval: Duration,
    ) -> io::Result<(Self, AssociationSender)> {
        if interval.is_zero() || interval >= Duration::from_millis(lease_ms) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let monitor = Monitor::new(capacity, lease_ms).map_err(|_| io::ErrorKind::InvalidInput)?;
        let (send, associations) = mpsc::sync_channel(capacity);
        Ok((
            Self {
                monitor: Arc::new(Mutex::new(monitor)),
                associations,
                interval,
                capacity,
            },
            AssociationSender(send),
        ))
    }

    pub fn monitor(&self) -> Arc<Mutex<Monitor>> {
        Arc::clone(&self.monitor)
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, Monitor>> {
        self.monitor.lock().map_err(|_| fault())
    }
}

type Watches = BTreeMap<(VaultId, [u8; 16]), DeviceWatch>;

pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Worker {
    pub(super) fn start(
        configuration: Configuration,
        authority: Arc<Coordinator>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("mexasafe-device-watch".into())
            .spawn(move || {
                let mut watches = Watches::new();
                let result = run(&configuration, &authority, &signal, &mut watches);
                let revoked = invalidate(&configuration, &authority, &watches);
                result.and(revoked)
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub(super) fn require_running(&self) -> io::Result<()> {
        if self.thread.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(fault());
        }
        Ok(())
    }

    pub(super) fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }

    pub(super) fn shutdown(mut self, deadline: Instant) -> io::Result<()> {
        self.request_stop();
        let task = self.thread.take().ok_or_else(fault)?;
        while !task.is_finished() {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(wait.min(Duration::from_millis(10)));
        }
        task.join().map_err(|_| fault())?
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.request_stop();
    }
}

fn run(
    configuration: &Configuration,
    authority: &Coordinator,
    stop: &AtomicBool,
    watches: &mut Watches,
) -> io::Result<()> {
    while !stop.load(Ordering::Acquire) {
        let started = Instant::now();
        configuration
            .lock()?
            .expire(authority)
            .map_err(|_| fault())?;
        let mut failure = false;
        watches.retain(|_, watch| {
            if failure || stop.load(Ordering::Acquire) {
                return true;
            }
            match watch.refresh(authority, &configuration.monitor) {
                Ok(()) => true,
                Err(
                    WatchError::ConnectionEnded
                    | WatchError::Monitor(PresenceError::ConnectionEnded),
                ) => false,
                Err(_) => {
                    failure = true;
                    true
                }
            }
        });
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if failure {
            return Err(fault());
        }
        // The configuration bounds commands and watched devices per pass.
        for _ in 0..configuration.capacity {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            match configuration.associations.try_recv() {
                Ok(candidate) => {
                    let result = register(configuration, authority, watches, candidate);
                    if stop.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    result?;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Err(fault()),
            }
        }

        thread::park_timeout(configuration.interval.saturating_sub(started.elapsed()));
    }
    Ok(())
}

fn register(
    configuration: &Configuration,
    authority: &Coordinator,
    watches: &mut Watches,
    candidate: Candidate,
) -> io::Result<()> {
    let Candidate {
        association,
        publication,
    } = candidate;
    let cancelled = || {
        publication
            .as_ref()
            .is_some_and(|item| item.cancelled.load(Ordering::Acquire))
    };
    let recipient = association.recipient();
    let key = (recipient.vault, recipient.record_id);
    let mut published = false;
    if !cancelled() && (watches.len() < configuration.capacity || watches.contains_key(&key)) {
        match DeviceWatch::register(authority, &configuration.monitor, *association) {
            Ok(watch) if cancelled() => {
                let mut monitor = configuration.lock()?;
                watch
                    .invalidate(authority, &mut monitor)
                    .map_err(|_| fault())?;
                watches.remove(&key);
            }
            Ok(watch) => {
                watches.insert(key, watch);
                published = true;
            }
            Err(
                WatchError::MonitorUnavailable | WatchError::Monitor(PresenceError::Authority(_)),
            ) => {
                return Err(fault());
            }
            Err(_) => {}
        }
    }
    if let Some(publication) = publication {
        let _ = publication.result.send(published);
    }
    Ok(())
}

fn invalidate(
    configuration: &Configuration,
    authority: &Coordinator,
    watches: &Watches,
) -> io::Result<()> {
    let mut monitor = configuration.lock()?;
    for watch in watches.values() {
        watch
            .invalidate(authority, &mut monitor)
            .map_err(|_| fault())?;
    }
    Ok(())
}

fn fault() -> io::Error {
    io::Error::other("hardware connection worker failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_worker_has_orderly_shutdown() {
        let interval = Duration::from_millis(5);
        assert!(Configuration::new(1, 5, interval).is_err());
        let (configuration, _adapter) = Configuration::new(1, 100, interval).unwrap();
        let authority = Arc::new(Coordinator::new([5; 8], 1, Vec::new()));
        let worker = Worker::start(configuration, authority).unwrap();
        worker.require_running().unwrap();
        worker
            .shutdown(Instant::now() + Duration::from_secs(2))
            .unwrap();
    }

    #[test]
    fn losing_the_association_source_faults_the_worker() {
        let (configuration, adapter) =
            Configuration::new(1, 100, Duration::from_millis(5)).unwrap();
        drop(adapter);
        let worker = Worker::start(
            configuration,
            Arc::new(Coordinator::new([6; 8], 1, Vec::new())),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && worker.require_running().is_ok() {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(worker.require_running().is_err());
        assert_eq!(
            worker.shutdown(deadline).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }
}
