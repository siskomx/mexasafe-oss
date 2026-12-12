//! Own a brokered workspace's worker and filter attachment together.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use vault_protocol::SessionId;

use super::{
    Coordinator, ExecutionIdentity, WindowsWorkspace, WorkspaceError,
    filter_port::{self, RegisteredReply},
    pool::VolumeLease,
};

pub(crate) type CollectionSaveRetry =
    Box<dyn FnOnce(Instant, &dyn Fn() -> bool) -> Result<(), WorkspaceError> + Send>;

#[derive(Debug)]
pub enum Error {
    Provider(filter_port::Error),
    WorkerStart(io::Error),
    WorkerPanicked,
    VolumeAccess(io::Error),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    WinFsp(&'static str, i32),
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    Dokany(io::Error),
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
enum NativeMount {
    WinFsp(super::winfsp::native::Mount),
    #[cfg(feature = "dokany-pilot")]
    Dokany(super::winfsp::native::dokany::Mount),
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
impl NativeMount {
    fn is_alive(&self) -> bool {
        match self {
            Self::WinFsp(mount) => mount.is_alive(),
            #[cfg(feature = "dokany-pilot")]
            Self::Dokany(mount) => mount.is_alive(),
        }
    }

    fn settle_collection(
        &self,
        caller: ExecutionIdentity,
        deadline: Instant,
    ) -> Result<bool, WorkspaceError> {
        match self {
            Self::WinFsp(mount) => mount.settle_collection(caller, deadline),
            #[cfg(feature = "dokany-pilot")]
            Self::Dokany(mount) => mount.settle_collection(caller, deadline),
        }
    }
}

/// The caller owns volume provisioning and keeps the app suspended until
/// this owner reports successful attachment and a listening worker.
pub struct AttachedWorkspace {
    session: SessionId,
    volume: VolumeLease,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), filter_port::Error>>>,
    attached: bool,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    native: Option<NativeMount>,
}

impl AttachedWorkspace {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn fixture_delivery_counts(&self) -> Option<(u32, u32)> {
        match self.native.as_ref()? {
            NativeMount::WinFsp(mount) => mount.fixture_delivery_counts(),
            #[cfg(feature = "dokany-pilot")]
            NativeMount::Dokany(_) => None,
        }
    }

    pub(crate) fn collection_save_retry(
        &self,
        caller: ExecutionIdentity,
    ) -> Option<CollectionSaveRetry> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some(mount) = self.native.as_ref().filter(|mount| mount.is_alive()) {
            let state = match mount {
                NativeMount::WinFsp(mount) => mount.settlement_state(),
                #[cfg(feature = "dokany-pilot")]
                NativeMount::Dokany(mount) => mount.settlement_state(),
            };
            let stop = Arc::clone(&self.stop);
            return Some(Box::new(move |deadline, current| {
                let state = state
                    .upgrade()
                    .ok_or_else(|| super::OpenError::Delivery(io::ErrorKind::BrokenPipe.into()))?;
                let check = || {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    if stop.load(Ordering::Acquire) || !current() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    Ok(())
                };
                super::winfsp::native::retry_held_collection_save(&state, caller, &check)
            }));
        }
        let _ = caller;
        None
    }

    pub fn start(
        authority: Arc<Coordinator>,
        workspace: WindowsWorkspace,
        volume: VolumeLease,
        timeout_ms: u32,
        app: (Option<&[u8]>, &str),
    ) -> Result<Self, Error> {
        // ADR 0776: only local directory mounts support a normal-token app.
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        let permits_normal_token = volume.is_dokany();
        #[cfg(not(all(feature = "dokany-pilot", mexasafe_native_workspace)))]
        let permits_normal_token = false;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let permits_normal_token = permits_normal_token || volume.is_local_winfsp_mount();
        if app.0.is_none() && !permits_normal_token {
            return Err(Error::VolumeAccess(io::ErrorKind::PermissionDenied.into()));
        }
        let target = workspace.target();
        let session = target.session;
        let execution = workspace
            .peer
            .live_execution()
            .map_err(|error| Error::Provider(filter_port::Error::Peer(error)))?;
        authority
            .authorize_view(execution, target)
            .map_err(|error| Error::Provider(filter_port::Error::Authority(error)))?;
        let stop = Arc::new(AtomicBool::new(false));
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if volume.is_native_mount() {
            use crate::ipc::windows::{native_sid_text, service_user_sid};
            let service = service_user_sid()
                .map_err(|error| Error::Provider(filter_port::Error::Peer(error)))?;
            let container = app
                .0
                .map(native_sid_text)
                .transpose()
                .map_err(|error| Error::Provider(filter_port::Error::Peer(error)))?;
            if container
                .as_ref()
                .is_some_and(|sid| !sid.starts_with("S-1-15-2-"))
            {
                return Err(Error::VolumeAccess(io::ErrorKind::PermissionDenied.into()));
            }
            let user = app.1;
            let mut owner = Self {
                session,
                volume,
                stop,
                worker: None,
                attached: false,
                native: None,
            };
            owner.volume.require_cleanup();
            #[cfg(feature = "dokany-pilot")]
            let may_edit =
                owner.volume.is_dokany() && authority.authorize_edit(execution, target).is_ok();
            let companion = workspace.peer.is_companion();
            let workspace = super::winfsp::WinFspWorkspace::new(authority, workspace);
            #[cfg(feature = "dokany-pilot")]
            if owner.volume.is_dokany() {
                // The virtual filesystem needs DELETE-capable draft opens for
                // replacement. The provider checks the live edit grant and
                // refuses direct deletion of the primary stream. ReplaceFileW
                // requests WRITE_DAC for descriptor preservation. The provider
                // accepts only security updates identical to its descriptor.
                let access = if may_edit { "GRGWGXSDWD" } else { "GRGWGXSD" };
                let package_access = container
                    .as_ref()
                    .map_or_else(String::new, |sid| format!("(A;;{access};;;{sid})"));
                let descriptor = format!(
                    "O:{service}G:SYD:P(A;;FA;;;{service})(A;;{access};;;{user}){package_access}S:(ML;;NW;;;LW)"
                );
                let mount = super::winfsp::native::dokany::Mount::start(
                    std::path::Path::new(owner.volume.workspace_root()),
                    &descriptor,
                    workspace,
                )
                .map_err(Error::Dokany)?;
                owner.native = Some(NativeMount::Dokany(mount));
                return Ok(owner);
            }
            use super::winfsp::native::{Mount, MountLocation};

            let label = if container.is_some() {
                "S:(ML;;NW;;;LW)"
            } else {
                ""
            };
            let security = |rights: &str| {
                let package_access = container
                    .as_ref()
                    .map_or_else(String::new, |sid| format!("(A;;{rights};;;{sid})"));
                format!(
                    "O:{service}G:SYD:P(A;;FA;;;{service})(A;;{rights};;;{user}){package_access}"
                )
            };
            // Permit low-integrity writes only to virtual objects, where admission and
            // session mode govern the request.
            let descriptor = format!("{}{label}", security("FA"));
            let path = owner.volume.workspace_root();
            let backing;
            let mount_descriptor;
            let location = if owner.volume.is_local_winfsp_mount() {
                // ADR 0776: the ordinary directory mount works under a service SID.
                // Companion apps may read and traverse the backing mount directory.
                mount_descriptor = security(if companion { "FRFX" } else { "FA" });
                backing = owner
                    .volume
                    .winfsp_local_mount_path()
                    .map_err(Error::VolumeAccess)?;
                MountLocation::Disk(&backing, Some(&mount_descriptor))
            } else {
                backing = owner
                    .volume
                    .winfsp_backing_directory()
                    .map_err(Error::VolumeAccess)?;
                MountLocation::LocalUnc(path, &backing)
            };
            let mount = Mount::start(location, &descriptor, workspace)
                .map_err(|(stage, status)| Error::WinFsp(stage, status))?;
            owner.native = Some(NativeMount::WinFsp(mount));
            return Ok(owner);
        }
        let worker_stop = Arc::clone(&stop);
        let (ready, ready_state) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("mexasafe-workspace-provider".into())
            .spawn(move || {
                let registration = RegisteredReply::connect(session)?;
                if ready.send(()).is_err() {
                    return Ok(());
                }
                workspace.serve_filter_port(&authority, registration, &worker_stop)
            })
            .map_err(Error::WorkerStart)?;

        let mut owner = Self {
            session,
            volume,
            stop,
            worker: Some(worker),
            attached: false,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            native: None,
        };
        if ready_state.recv().is_err() {
            owner.stop_worker()?;
            return Err(Error::WorkerStart(io::ErrorKind::BrokenPipe.into()));
        }
        owner.volume.require_cleanup();
        filter_port::attach_workspace_volume(
            session,
            owner.volume.volume().placeholder(),
            timeout_ms,
        )
        .map_err(Error::Provider)?;
        owner.attached = true;
        owner
            .volume
            .volume_mut()
            .grant_app(
                app.0
                    .ok_or_else(|| Error::VolumeAccess(io::ErrorKind::PermissionDenied.into()))?,
            )
            .map_err(Error::VolumeAccess)?;
        if owner.worker_finished() {
            owner.shutdown()?;
            return Err(Error::WorkerStart(io::ErrorKind::BrokenPipe.into()));
        }
        Ok(owner)
    }

    pub fn worker_finished(&self) -> bool {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if self.volume.is_native_mount() {
            return self.stop.load(Ordering::Acquire)
                || self.native.as_ref().is_none_or(|mount| !mount.is_alive());
        }
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn begin_shutdown(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub(crate) fn settle_collection(
        &self,
        caller: ExecutionIdentity,
        deadline: Instant,
    ) -> Result<bool, WorkspaceError> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some(mount) = self
            .native
            .as_ref()
            .filter(|mount| !self.stop.load(Ordering::Acquire) && mount.is_alive())
        {
            return mount.settle_collection(caller, deadline);
        }
        let _ = (caller, deadline);
        Ok(true)
    }

    /// The launcher stops the app and revokes its grant before shutdown.
    /// Keep ownership and retry if the native detach fails.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.cleanup(true)
    }

    fn cleanup(&mut self, allow_reuse: bool) -> Result<(), Error> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if self.volume.is_native_mount() {
            self.begin_shutdown();
            drop(self.native.take());
            self.volume
                .verify_native_unmounted()
                .map_err(Error::VolumeAccess)?;
            if allow_reuse {
                self.volume.complete_cleanup();
            }
            return Ok(());
        }
        let worker = self.stop_worker();
        self.volume
            .volume_mut()
            .clear_app()
            .map_err(Error::VolumeAccess)?;
        if self.attached {
            filter_port::detach_workspace_volume(self.session, self.volume.volume().placeholder())
                .map_err(Error::Provider)?;
            self.attached = false;
            if allow_reuse {
                self.volume.complete_cleanup();
            }
        }
        worker
    }

    fn stop_worker(&mut self) -> Result<(), Error> {
        self.begin_shutdown();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| Error::WorkerPanicked)?
                .map_err(Error::Provider)?;
        }
        Ok(())
    }
}

impl Drop for AttachedWorkspace {
    fn drop(&mut self) {
        let _ = self.cleanup(false);
    }
}
