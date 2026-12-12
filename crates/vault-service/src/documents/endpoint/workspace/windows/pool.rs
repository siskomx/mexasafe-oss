//! Lease each installed workspace volume to at most one app session.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use super::volume::ProvisionedVolume;
use crate::{
    installed_policy::{AppIsolation, WorkspaceBackend},
    ipc::windows::service_user_sid,
    windows_security::{
        PinnedServiceDirectory, caller_available_disk_bytes, pin_service_directory,
    },
};
use vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES;

pub(crate) struct GenericStagingLimits {
    pub(crate) file_bytes: u64,
    pub(crate) aggregate_bytes: u64,
}

pub(crate) fn generic_staging_limits(
    original: u64,
    available: u64,
    reserved: u64,
    slots: usize,
) -> io::Result<GenericStagingLimits> {
    let share = available / 4;
    let aggregate_bytes = (share
        / u64::try_from(slots)
            .ok()
            .filter(|n| *n != 0)
            .ok_or(io::ErrorKind::InvalidInput)?)
    .min(
        share
            .checked_sub(reserved)
            .ok_or(io::ErrorKind::StorageFull)?,
    );
    if original > aggregate_bytes || aggregate_bytes == 0 {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(GenericStagingLimits {
        file_bytes: generic_file_bytes(original)?,
        aggregate_bytes,
    })
}

pub(crate) fn generic_file_bytes(original: u64) -> io::Result<u64> {
    // The margin also accommodates replacement and scratch files for a small source.
    let margin = (original / 4).max(64 * 1024 * 1024);
    let limit = original
        .checked_add(margin)
        .ok_or(io::ErrorKind::FileTooLarge)?;
    let representable = vault_protocol::document::MAX_NAMED_WORKSPACE_STREAM_BYTES;
    if original > representable {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(limit.min(representable))
}

#[test]
fn generic_staging_uses_original_size_and_reserved_disk_share() {
    let gib = 1024 * 1024 * 1024_u64;
    let limits = generic_staging_limits(gib, 1024 * gib, 0, 2).unwrap();
    assert_eq!(limits.file_bytes, gib + gib / 4);
    assert_eq!(limits.aggregate_bytes, 128 * gib);
    let second = generic_staging_limits(1, 1024 * gib, 200 * gib, 2).unwrap();
    assert_eq!(second.aggregate_bytes, 56 * gib);
    assert_eq!(generic_file_bytes(1).unwrap(), 64 * 1024 * 1024 + 1);
    assert_eq!(
        generic_file_bytes(128 * 1024 * 1024).unwrap(),
        192 * 1024 * 1024
    );
    assert!(generic_staging_limits(1, 1024, 257, 2).is_err());
    assert!(generic_staging_limits(257, 1024, 0, 1).is_err());
    assert!(generic_staging_limits(0, 1024, 0, 0).is_err());
    assert!(generic_file_bytes(u64::MAX).is_err());
    let maximum = vault_protocol::document::MAX_NAMED_WORKSPACE_STREAM_BYTES;
    let above_four_gib = u64::from(u32::MAX);
    assert_eq!(
        generic_file_bytes(above_four_gib).unwrap(),
        above_four_gib + above_four_gib / 4
    );
    assert_eq!(generic_file_bytes(maximum).unwrap(), maximum);
    assert!(generic_file_bytes(maximum + 1).is_err());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Available,
    Leased { scratch_bytes: u64 },
    Quarantined,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MountPlacement {
    Any,
    Local,
    StrictCompanion,
}

#[derive(Clone, Default)]
pub(crate) struct WorkspacePool {
    slots: Arc<Mutex<BTreeMap<String, (WorkspaceBackend, State)>>>,
}

impl WorkspacePool {
    pub(crate) fn from_installed(
        roots: impl IntoIterator<Item = (String, WorkspaceBackend)>,
    ) -> Self {
        Self {
            slots: Arc::new(Mutex::new(
                roots
                    .into_iter()
                    .map(|(root, backend)| (root, (backend, State::Available)))
                    .collect(),
            )),
        }
    }

    pub(crate) fn acquire(
        &self,
        scratch_directory: &Path,
        transfer_limit: u32,
        workspace_budget: u64,
        isolation: AppIsolation,
        companion: bool,
        provider: Option<WorkspaceBackend>,
    ) -> io::Result<VolumeLease> {
        let mount = if companion && isolation == AppIsolation::Strict {
            MountPlacement::StrictCompanion
        } else if companion || isolation == AppIsolation::Contained {
            MountPlacement::Local
        } else {
            MountPlacement::Any
        };
        self.acquire_matching(
            scratch_directory,
            if !companion && transfer_limit > DEFAULT_LOCAL_TRANSFER_BYTES {
                workspace_budget
            } else {
                0
            },
            mount,
            provider,
        )
    }

    pub(crate) fn acquire_with_scratch(
        &self,
        scratch_directory: &Path,
        scratch_bytes: u64,
        provider: Option<WorkspaceBackend>,
    ) -> io::Result<VolumeLease> {
        self.acquire_matching(
            scratch_directory,
            scratch_bytes,
            MountPlacement::Any,
            provider,
        )
    }

    fn acquire_matching(
        &self,
        scratch_directory: &Path,
        scratch_bytes: u64,
        mount: MountPlacement,
        provider: Option<WorkspaceBackend>,
    ) -> io::Result<VolumeLease> {
        let scratch = if scratch_bytes != 0 {
            let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
            let pin = pin_service_directory(scratch_directory, &owner)?;
            Some((
                pin,
                caller_available_disk_bytes(scratch_directory)?,
                scratch_bytes,
            ))
        } else {
            None
        };
        let mut unavailable = Vec::new();
        loop {
            let (root, backend) = {
                let mut slots = self.slots.lock().map_err(|_| io::ErrorKind::Other)?;
                let (root, backend) = select_slot(&slots, &unavailable, mount, provider)
                    .map(|(root, (backend, _))| (root.clone(), *backend))
                    .ok_or(io::ErrorKind::ResourceBusy)?;
                if let Some((_, available, bytes)) = &scratch {
                    let leased = slots.values().filter_map(|(_, state)| match state {
                        State::Leased { scratch_bytes } => Some(*scratch_bytes),
                        _ => None,
                    });
                    check_scratch_budget(*available, *bytes, leased)?;
                }
                slots.insert(root.clone(), (backend, State::Leased { scratch_bytes }));
                (root, backend)
            };
            #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
            if backend == WorkspaceBackend::Dokany {
                if super::winfsp::native::dokany::available()
                    && let Ok(directory) = pin_dokany_slot(&root)
                {
                    return Ok(VolumeLease {
                        pool: Arc::clone(&self.slots),
                        backend,
                        root,
                        volume: None,
                        _scratch: scratch.map(|(pin, _, _)| pin),
                        reusable: true,
                        winfsp_mount: None,
                        dokany_mount: Some(directory),
                    });
                }
                let mut slots = self.slots.lock().map_err(|_| io::ErrorKind::Other)?;
                slots.insert(root.clone(), (backend, State::Available));
                unavailable.push(root);
                continue;
            }
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            if matches!(
                backend,
                WorkspaceBackend::WinFsp | WorkspaceBackend::WinFspLocal
            ) {
                let open_slot = || {
                    let parent = pin_winfsp_slot(&root)?;
                    if !super::winfsp::native::available(backend == WorkspaceBackend::WinFsp) {
                        return Err(io::ErrorKind::ResourceBusy.into());
                    }
                    // ADR 0776: the protected parent is pinned before exposing a local mount path.
                    if backend == WorkspaceBackend::WinFspLocal {
                        return Ok((root.clone(), parent));
                    }
                    #[cfg(test)]
                    if std::env::var_os("MEXASAFE_WINFSP_TEST_MOUNT_MANAGER").is_some() {
                        if !super::winfsp::native::registered_fixture_root(&root) {
                            return Err(io::ErrorKind::InvalidInput.into());
                        }
                        return Ok((root.clone(), parent));
                    }
                    let unc = super::winfsp::native::new_local_unc_root()?;
                    if !super::winfsp::native::local_unc_available(&unc) {
                        return Err(io::ErrorKind::ResourceBusy.into());
                    }
                    Ok::<_, io::Error>((unc, parent))
                };
                if let Ok((unc, parent)) = open_slot() {
                    return Ok(VolumeLease {
                        pool: Arc::clone(&self.slots),
                        backend,
                        root,
                        volume: None,
                        _scratch: scratch.map(|(pin, _, _)| pin),
                        reusable: true,
                        winfsp_mount: Some((unc, parent)),
                        #[cfg(feature = "dokany-pilot")]
                        dokany_mount: None,
                    });
                }
                let mut slots = self.slots.lock().map_err(|_| io::ErrorKind::Other)?;
                slots.insert(root.clone(), (backend, State::Available));
                unavailable.push(root);
                continue;
            }
            match ProvisionedVolume::open(root.clone()) {
                Ok(Some(volume)) => {
                    return Ok(VolumeLease {
                        pool: Arc::clone(&self.slots),
                        backend,
                        root,
                        volume: Some(volume),
                        _scratch: scratch.map(|(pin, _, _)| pin),
                        reusable: true,
                        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                        winfsp_mount: None,
                        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
                        dokany_mount: None,
                    });
                }
                Ok(None) => {
                    let mut slots = self.slots.lock().map_err(|_| io::ErrorKind::Other)?;
                    slots.insert(root.clone(), (backend, State::Available));
                    unavailable.push(root);
                }
                Err(_) => {
                    let mut slots = self.slots.lock().map_err(|_| io::ErrorKind::Other)?;
                    slots.insert(root, (backend, State::Quarantined));
                }
            }
        }
    }
}

fn select_slot<'a>(
    slots: &'a BTreeMap<String, (WorkspaceBackend, State)>,
    unavailable: &[String],
    mount: MountPlacement,
    provider: Option<WorkspaceBackend>,
) -> Option<(&'a String, &'a (WorkspaceBackend, State))> {
    let mut eligible = slots.iter().filter(|(root, (backend, state))| {
        *state == State::Available
            && !unavailable.contains(root)
            && provider.is_none_or(|required| *backend == required)
            && (mount == MountPlacement::Any || backend.is_local_mount())
    });
    let first = eligible.next()?;
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    if provider.is_none()
        && mount == MountPlacement::StrictCompanion
        && first.1.0 == WorkspaceBackend::WinFspLocal
    {
        // The signed WinFsp disk can deny the companion AppContainer before any file callback.
        return eligible
            .find(|(_, (backend, _))| *backend == WorkspaceBackend::Dokany)
            .or(Some(first));
    }
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    if provider.is_none()
        && mount == MountPlacement::Any
        && first.1.0 == WorkspaceBackend::WinFspLocal
    {
        // The stock signed disk mount may reject the AppContainer before
        // WinFsp can verify its open. Prefer the loopback slot for Strict apps.
        return eligible
            .find(|(_, (backend, _))| *backend == WorkspaceBackend::WinFsp)
            .or(Some(first));
    }
    Some(first)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn pin_winfsp_slot(root: &str) -> io::Result<PinnedServiceDirectory> {
    let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
    pin_winfsp_slot_for_owner(root, &owner)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn pin_winfsp_slot_for_owner(root: &str, owner: &str) -> io::Result<PinnedServiceDirectory> {
    // ADR 0776: check the absent slot relative to the protected volume, rather than a DOS alias.
    let path = Path::new(root);
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = crate::windows_security::pin_workspace_mount_directory(parent, owner)?;
    let canonical = winfsp_local_path(&parent, path)?;
    let canonical = canonical.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if !super::winfsp::native::slot_available(canonical) {
        return Err(io::ErrorKind::ResourceBusy.into());
    }
    Ok(parent)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn winfsp_local_path(parent: &PinnedServiceDirectory, configured: &Path) -> io::Result<PathBuf> {
    let leaf = configured.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(parent.volume_guid_path()?.join(leaf))
}

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
pub(crate) fn pin_dokany_slot(root: &str) -> io::Result<PinnedServiceDirectory> {
    let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
    pin_dokany_slot_for_owner(root, &owner)
}

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
fn pin_dokany_slot_for_owner(root: &str, owner: &str) -> io::Result<PinnedServiceDirectory> {
    let directory = crate::windows_security::pin_workspace_mount_directory(Path::new(root), owner)?;
    if std::fs::read_dir(directory.volume_guid_path()?)?
        .next()
        .is_some()
    {
        return Err(io::ErrorKind::ResourceBusy.into());
    }
    Ok(directory)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn pin_local_workspace_slot(
    root: &str,
    owner: &str,
    backend: WorkspaceBackend,
) -> io::Result<PinnedServiceDirectory> {
    match backend {
        WorkspaceBackend::WinFspLocal => pin_winfsp_slot_for_owner(root, owner),
        #[cfg(feature = "dokany-pilot")]
        WorkspaceBackend::Dokany => pin_dokany_slot_for_owner(root, owner),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

fn check_scratch_budget(
    available: u64,
    requested: u64,
    mut leased: impl Iterator<Item = u64>,
) -> io::Result<()> {
    // Existing reservations may already occupy some measured disk space.
    // Count them in full so simultaneous opens cannot both claim it.
    let required = leased
        .try_fold(requested, u64::checked_add)
        .ok_or(io::ErrorKind::StorageFull)?;
    if required > available {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

pub struct VolumeLease {
    pool: Arc<Mutex<BTreeMap<String, (WorkspaceBackend, State)>>>,
    backend: WorkspaceBackend,
    root: String,
    volume: Option<ProvisionedVolume>,
    _scratch: Option<PinnedServiceDirectory>,
    reusable: bool,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    winfsp_mount: Option<(String, PinnedServiceDirectory)>,
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    dokany_mount: Option<PinnedServiceDirectory>,
}

impl VolumeLease {
    pub(crate) fn reserve_generic_staging(
        &mut self,
        directory: &Path,
        original: u64,
    ) -> io::Result<GenericStagingLimits> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let pin = pin_service_directory(directory, &owner)?;
        let available = caller_available_disk_bytes(directory)?;
        let mut slots = self.pool.lock().map_err(|_| io::ErrorKind::Other)?;
        if !matches!(
            slots.get(&self.root),
            Some((_, State::Leased { scratch_bytes: 0 }))
        ) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let reserved = slots.values().try_fold(0_u64, |sum, (_, state)| {
            sum.checked_add(match state {
                State::Leased { scratch_bytes } => *scratch_bytes,
                _ => 0,
            })
            .ok_or(io::ErrorKind::StorageFull)
        })?;
        let limits = generic_staging_limits(original, available, reserved, slots.len())?;
        slots.get_mut(&self.root).ok_or(io::ErrorKind::NotFound)?.1 = State::Leased {
            scratch_bytes: limits.aggregate_bytes,
        };
        self._scratch = Some(pin);
        Ok(limits)
    }

    pub(crate) fn backend(&self) -> WorkspaceBackend {
        self.backend
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn winfsp_backing_directory(&self) -> io::Result<PathBuf> {
        let (_, parent) = self
            .winfsp_mount
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?;
        parent.volume_guid_path()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn winfsp_local_mount_path(&self) -> io::Result<PathBuf> {
        let (_, parent) = self
            .winfsp_mount
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?;
        winfsp_local_path(parent, Path::new(&self.root))
    }

    pub(crate) fn workspace_root(&self) -> &str {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some((root, _)) = &self.winfsp_mount {
            return root;
        }
        &self.root
    }

    pub fn document_path(&self, leaf: &str) -> io::Result<PathBuf> {
        if self.volume.is_none() {
            if !vault_protocol::broker::export::valid_windows_file_name(leaf) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            return Ok(PathBuf::from(self.workspace_root()).join(leaf));
        }
        self.volume().document_path(leaf)
    }

    pub(crate) fn mount_working_directory(&self) -> Option<&Path> {
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        if self.is_dokany() {
            // The lease pins an empty directory that exists before mount attachment.
            return Some(Path::new(self.workspace_root()));
        }
        None
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn is_native_mount(&self) -> bool {
        self.volume.is_none()
    }

    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    pub(crate) fn is_dokany(&self) -> bool {
        self.dokany_mount.is_some()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn verify_native_unmounted(&self) -> io::Result<()> {
        #[cfg(feature = "dokany-pilot")]
        if self.is_dokany() {
            return pin_dokany_slot(self.workspace_root()).map(drop);
        }
        if self.is_local_winfsp_mount() {
            let path = self.winfsp_local_mount_path()?;
            let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
            return super::winfsp::native::slot_available(path)
                .then_some(())
                .ok_or_else(|| io::ErrorKind::ResourceBusy.into());
        }
        if super::winfsp::native::local_unc_available(self.workspace_root()) {
            return Ok(());
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn is_local_winfsp_mount(&self) -> bool {
        self.winfsp_mount
            .as_ref()
            .is_some_and(|(root, _)| root == &self.root)
    }

    pub(super) fn volume(&self) -> &ProvisionedVolume {
        self.volume.as_ref().expect("live volume lease")
    }

    pub(super) fn volume_mut(&mut self) -> &mut ProvisionedVolume {
        self.volume.as_mut().expect("live volume lease")
    }

    pub(super) fn require_cleanup(&mut self) {
        self.reusable = false;
    }

    pub(super) fn complete_cleanup(&mut self) {
        self.reusable = true;
    }
}

impl Drop for VolumeLease {
    fn drop(&mut self) {
        // Close both pinned handles before another caller can claim the slot.
        drop(self.volume.take());
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        drop(self.winfsp_mount.take());
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        drop(self.dokany_mount.take());
        if let Ok(mut slots) = self.pool.lock()
            && let Some((_, state)) = slots.get_mut(&self.root)
        {
            *state = if self.reusable {
                State::Available
            } else {
                State::Quarantined
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mount_selection_skips_unsuitable_slots() {
        // ADR 0776: selection rejects a volume-GUID slot before opening the volume.
        let pool =
            WorkspacePool::from_installed([("unused".to_owned(), WorkspaceBackend::Minifilter)]);
        let result = pool.acquire(
            Path::new("unused"),
            DEFAULT_LOCAL_TRANSFER_BYTES,
            0,
            AppIsolation::Contained,
            false,
            None,
        );
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::ResourceBusy));
        assert!(
            pool.slots
                .lock()
                .unwrap()
                .get("unused")
                .is_some_and(|(_, state)| *state == State::Available)
        );
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            assert!(!WorkspaceBackend::WinFsp.is_local_mount());
            assert!(WorkspaceBackend::WinFspLocal.is_local_mount());
        }
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        assert!(WorkspaceBackend::Dokany.is_local_mount());
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn mixed_winfsp_slots_follow_app_isolation() {
        let pool = WorkspacePool::from_installed([
            ("a-disk".to_owned(), WorkspaceBackend::WinFspLocal),
            ("z-loopback".to_owned(), WorkspaceBackend::WinFsp),
        ]);
        let slots = pool.slots.lock().unwrap();
        assert_eq!(
            select_slot(&slots, &[], MountPlacement::Any, None)
                .unwrap()
                .0,
            "z-loopback"
        );
        assert_eq!(
            select_slot(&slots, &[], MountPlacement::Local, None)
                .unwrap()
                .0,
            "a-disk"
        );
        assert_eq!(
            select_slot(
                &slots,
                &["z-loopback".to_owned()],
                MountPlacement::Any,
                None
            )
            .unwrap()
            .0,
            "a-disk"
        );
    }

    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    #[test]
    fn automatic_strict_companion_prefers_dokany() {
        let pool = WorkspacePool::from_installed([
            ("a-disk".to_owned(), WorkspaceBackend::WinFspLocal),
            ("b-loopback".to_owned(), WorkspaceBackend::WinFsp),
            ("z-dokany".to_owned(), WorkspaceBackend::Dokany),
        ]);
        let slots = pool.slots.lock().unwrap();
        use MountPlacement::{Local, StrictCompanion};

        assert_eq!(
            select_slot(&slots, &[], StrictCompanion, None).unwrap().0,
            "z-dokany"
        );
        assert_eq!(select_slot(&slots, &[], Local, None).unwrap().0, "a-disk");
        assert_eq!(
            select_slot(
                &slots,
                &[],
                StrictCompanion,
                Some(WorkspaceBackend::WinFspLocal)
            )
            .unwrap()
            .0,
            "a-disk"
        );
        let unavailable = ["z-dokany".to_owned()];
        assert_eq!(
            select_slot(&slots, &unavailable, StrictCompanion, None)
                .unwrap()
                .0,
            "a-disk"
        );
        assert!(
            select_slot(
                &slots,
                &unavailable,
                StrictCompanion,
                Some(WorkspaceBackend::Dokany)
            )
            .is_none()
        );
    }

    #[test]
    fn scratch_capacity_counts_other_leases_and_rejects_overflow() {
        assert!(check_scratch_budget(12, 5, [4, 3].into_iter()).is_ok());
        assert_eq!(
            check_scratch_budget(12, 6, [4, 3].into_iter())
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull,
        );
        assert!(check_scratch_budget(12, 6, [4].into_iter()).is_ok());
        assert_eq!(
            check_scratch_budget(u64::MAX, u64::MAX, [1].into_iter())
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull,
        );
    }
}
