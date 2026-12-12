//! Runtime sources for native mounts explicitly enabled for sharing.

use std::thread;

use vault_protocol::{
    broker::{
        Refusal,
        protected_hosting::{Action, Status},
    },
    sharing::snapshot::MAX_EXTENDED_SHARED_BYTES,
};

use crate::{
    documents::{
        endpoint::workspace::windows::winfsp::native::protected_mount::MountedShare,
        protected_folder::shared_file::SharedFileRoute,
    },
    installed_policy::ProtectedSnapshotRule,
};

use super::*;

type SignIn = (PrincipalId, u64, u32, VaultId);

#[derive(Default)]
pub(super) struct ProtectedMounts {
    mounted: BTreeMap<SessionId, (MountedShare, InteractiveSession)>,
    enabled: BTreeMap<SignIn, Arc<AtomicBool>>,
}

pub(in crate::host) struct ProtectedHostSource {
    mount: MountedShare,
    interactive: InteractiveSession,
    route: SharedFileRoute,
    enabled: Arc<AtomicBool>,
}

impl ProtectedMounts {
    pub(super) fn register(
        &mut self,
        session: SessionId,
        source: MountedShare,
        interactive: InteractiveSession,
    ) {
        self.mounted.insert(session, (source, interactive));
    }

    pub(super) fn remove(&mut self, session: SessionId) {
        if let Some((mount, _)) = self.mounted.remove(&session) {
            let owner = mount.caller();
            let vault = mount.collection().vault;
            if !self.mounted.values().any(|(other, _)| {
                other.collection().vault == vault && other.caller().same_sign_in(owner)
            }) {
                self.set_serving(owner, vault, false);
            }
        }
    }

    fn serving(&self, owner: ExecutionIdentity, vault: VaultId) -> bool {
        self.enabled
            .get(&sign_in(owner, vault))
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn set_serving(&mut self, owner: ExecutionIdentity, vault: VaultId, enabled: bool) {
        let key = sign_in(owner, vault);
        if enabled {
            self.enabled
                .entry(key)
                .or_insert_with(|| Arc::new(AtomicBool::new(true)));
        } else if let Some(current) = self.enabled.remove(&key) {
            current.store(false, Ordering::Release);
        }
    }

    pub(super) fn control(
        &mut self,
        authority: &Coordinator,
        owner: ExecutionIdentity,
        vault: VaultId,
        action: Action,
        collections: &BTreeSet<[u8; 16]>,
    ) -> Result<Status, Refusal> {
        if action == Action::Stop {
            self.set_serving(owner, vault, false);
            return Ok(Status::Stopped);
        }
        let count = self
            .mounted
            .values()
            .filter_map(|(mount, interactive)| {
                let collection = mount.collection();
                (collection.vault == vault
                    && collections.contains(&collection.collection)
                    && mount.caller().same_sign_in(owner)
                    && interactive.require_current().is_ok()
                    && mount.current(authority).is_ok())
                .then_some(collection.collection)
            })
            .collect::<BTreeSet<_>>()
            .len();
        if count == 0 {
            self.set_serving(owner, vault, false);
            return if action == Action::Start {
                Err(Refusal::Unavailable)
            } else {
                Ok(Status::Stopped)
            };
        }
        if action == Action::Start {
            self.set_serving(owner, vault, true);
        }
        if self.serving(owner, vault) {
            let folders = u16::try_from(count).map_err(|_| Refusal::Unavailable)?;
            Ok(Status::Serving { folders })
        } else {
            Ok(Status::Stopped)
        }
    }

    pub(super) fn source(
        &self,
        authority: &Coordinator,
        vault: VaultId,
        resource: ResourceId,
        mode: Mode,
        rule: &ProtectedSnapshotRule,
    ) -> Option<ProtectedHostSource> {
        if mode == Mode::Edit && !rule.edit {
            return None;
        }
        self.mounted.values().find_map(|(mount, interactive)| {
            let owner = mount.caller();
            if owner.principal != rule.owner || !mount.matches(vault, rule.collection) {
                return None;
            }
            if !authority
                .permits_share_review(owner, vault, resource)
                .ok()?
            {
                return None;
            }
            let enabled = self.enabled.get(&sign_in(owner, vault))?;
            let source = ProtectedHostSource {
                mount: mount.clone(),
                interactive: interactive.clone(),
                route: SharedFileRoute {
                    collection: mount.collection(),
                    resource,
                    relative_path: rule.relative_path.clone(),
                },
                enabled: Arc::clone(enabled),
            };
            source.require_current(authority).ok()?;
            Some(source)
        })
    }
}

fn sign_in(caller: ExecutionIdentity, vault: VaultId) -> SignIn {
    (
        caller.principal,
        caller.logon,
        caller.windows_session,
        vault,
    )
}

impl ProtectedHostSource {
    pub(super) fn document(&self) -> HostedDocumentSource {
        self.mount.document(&self.route)
    }

    pub(super) fn require_current(&self, authority: &Coordinator) -> Result<(), DocumentError> {
        let owner = self.mount.caller();
        if !self.enabled.load(Ordering::Acquire)
            || self.interactive.require_current().is_err()
            || !authority
                .permits_share_review(owner, self.route.collection.vault, self.route.resource)
                .map_err(DocumentError::Authority)?
        {
            return Err(DocumentError::Authority(
                crate::coordinator::Error::Unavailable,
            ));
        }
        self.mount.current(authority)
    }

    pub(super) fn capture(
        &self,
        authority: &Coordinator,
        deadline: Instant,
        limit: u32,
        still_receiving: &mut dyn FnMut(bool) -> Result<Instant, ExchangeError>,
    ) -> Result<HostedSnapshot, ExchangeError> {
        let until = Mutex::new(still_receiving(false)?);
        let canceled = AtomicBool::new(false);
        let (send, response) = mpsc::sync_channel(1);
        thread::scope(|scope| {
            scope.spawn({
                let canceled = &canceled;
                let until = &until;
                move || {
                    let capture = self.mount.capture(
                        authority,
                        &self.route,
                        deadline,
                        limit.min(MAX_EXTENDED_SHARED_BYTES),
                        || {
                            let live_until = *until.lock().map_err(|_| unavailable())?;
                            if canceled.load(Ordering::Acquire) || Instant::now() >= live_until {
                                return Err(io::ErrorKind::ConnectionAborted.into());
                            }
                            self.require_current(authority).map_err(|_| unavailable())
                        },
                    );
                    let _ = send.send(capture);
                }
            });
            let result = (|| {
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(ExchangeError::Closed);
                    }
                    match response.recv_timeout(remaining.min(Duration::from_millis(50))) {
                        Ok(received) => {
                            still_receiving(false)?;
                            return received.map_err(ExchangeError::Document);
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            let next = still_receiving(true)?;
                            *until.lock().map_err(|_| ExchangeError::Closed)? = next;
                        }
                        Err(RecvTimeoutError::Disconnected) => return Err(ExchangeError::Closed),
                    }
                }
            })();
            canceled.store(true, Ordering::Release);
            result
        })
    }

    pub(super) fn commit(
        &self,
        authority: &Coordinator,
        commit: StagedCommit,
        still_waiting: &mut dyn FnMut(bool) -> io::Result<()>,
    ) -> Result<SavedVersion, ExchangeError> {
        still_waiting(false).map_err(ExchangeError::Io)?;
        let deadline = commit.deadline;
        let canceled = AtomicBool::new(false);
        let (send, response) = mpsc::sync_channel(1);
        thread::scope(|scope| {
            scope.spawn({
                let canceled = &canceled;
                move || {
                    let result = self.mount.commit(authority, &self.route, commit, || {
                        if canceled.load(Ordering::Acquire) {
                            return Err(io::ErrorKind::ConnectionAborted.into());
                        }
                        self.require_current(authority).map_err(|_| unavailable())
                    });
                    let _ = send.send(result);
                }
            });
            let result = loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break Err(ExchangeError::SaveUnconfirmed);
                }
                match response.recv_timeout(remaining.min(Duration::from_millis(50))) {
                    Ok(result) => break result.map_err(ExchangeError::Document),
                    Err(RecvTimeoutError::Timeout) if still_waiting(true).is_ok() => {}
                    Err(_) => break Err(ExchangeError::SaveUnconfirmed),
                }
            };
            canceled.store(true, Ordering::Release);
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::ProfileId;

    #[test]
    fn stopping_a_vault_closes_its_existing_authority_even_after_restart() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let different_vault = VaultId([7; 16]);
        let mut registry = ProtectedMounts::default();
        assert!(!registry.serving(owner, vault));
        registry.set_serving(owner, vault, true);
        let old = Arc::clone(&registry.enabled[&sign_in(owner, vault)]);
        assert!(!registry.serving(ExecutionIdentity { logon: 8, ..owner }, vault));
        registry.set_serving(owner, different_vault, true);
        registry.set_serving(owner, vault, false);
        assert!(!old.load(Ordering::Acquire));
        assert!(registry.serving(owner, different_vault));
        registry.set_serving(owner, vault, true);
        assert!(registry.serving(owner, vault));
        assert!(!old.load(Ordering::Acquire));
    }
}
