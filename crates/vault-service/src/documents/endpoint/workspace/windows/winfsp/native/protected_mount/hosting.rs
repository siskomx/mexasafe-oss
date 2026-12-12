//! Snapshot and publication custody for a hosted file on a current native mount.

use std::{
    io,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use vault_core::storage::envelope::CollectionIdentity;
use vault_protocol::{ResourceId, VaultId, sharing::snapshot::MAX_EXTENDED_SHARED_BYTES};

use crate::{
    coordinator::{HostedDocumentSource, HostedMount},
    documents::{
        SavedVersion, endpoint::AdapterStage, protected_folder::shared_file::SharedFileRoute,
        shared::HostedSnapshot,
    },
    ipc::windows::CiphertextStage,
    sharing::StagedCommit,
};

use super::{
    CheckedRead, Coordinator, DocumentError, DocumentTarget, FolderMetadataTarget, MountedFolder,
    Mutex, ProtectedMount,
};

/// The host's network worker can borrow the live mount without keeping it open.
#[derive(Clone)]
pub(crate) struct MountedShare {
    mount: Weak<Mutex<MountedFolder>>,
    lifetime: Weak<AtomicBool>,
    owner: HostedDocumentSource,
    collection: CollectionIdentity,
}

impl ProtectedMount {
    pub(crate) fn share_source_resource(
        &self,
        caller: crate::sessions::ExecutionIdentity,
        path: &str,
    ) -> Result<ResourceId, DocumentError> {
        let mut mount = self
            ._state
            .try_lock()
            .map_err(|_| vault_core::storage::sqlite::Error::CollectionBusy)?;
        let execution = mount.execution;
        if !caller.same_sign_in(execution) || mount.stop_hold {
            return Err(DocumentError::InvalidLocation);
        }
        let authority = mount.authority.clone();
        let (target, store) = mount.folder.mounted_store();
        let check = || {
            authority
                .protected_mount_credential(execution, target, store.key.identity())
                .map_err(DocumentError::Authority)
        };
        let credential = check()?;
        let resource = store.share_source_resource(path)?;
        if check()? != credential || !self.is_alive() {
            return Err(DocumentError::InvalidLocation);
        }
        Ok(resource)
    }

    pub(crate) fn hosted_source(&self) -> Result<MountedShare, DocumentError> {
        let mut mounted = self
            ._state
            .try_lock()
            .map_err(|_| DocumentError::SaveBusy)?;
        let authority = mounted.authority.clone();
        let execution = mounted.execution;
        let (target, store) = mounted.folder.mounted_store();
        let [anchor] = target.resources else {
            return Err(DocumentError::InvalidLocation);
        };
        let collection = store.key.identity();
        let credential = authority
            .protected_mount_credential(execution, target, collection)
            .map_err(DocumentError::Authority)?;
        Ok(MountedShare {
            mount: std::sync::Arc::downgrade(&self._state),
            lifetime: std::sync::Arc::downgrade(&self.share_lifetime),
            collection,
            owner: HostedDocumentSource {
                caller: execution,
                target: DocumentTarget {
                    session: target.session,
                    vault: target.vault,
                    resource: *anchor,
                },
                credential,
                mount: None,
            },
        })
    }
}

impl MountedShare {
    pub(crate) fn collection(&self) -> CollectionIdentity {
        self.collection
    }

    pub(crate) fn caller(&self) -> crate::sessions::ExecutionIdentity {
        self.owner.caller
    }

    pub(crate) fn document(&self, route: &SharedFileRoute) -> HostedDocumentSource {
        HostedDocumentSource {
            target: DocumentTarget {
                resource: route.resource,
                ..self.owner.target
            },
            mount: Some(HostedMount {
                collection: self.collection,
                anchor: self.owner.target.resource,
                grant_binding: route.grant_binding(),
            }),
            ..self.owner
        }
    }

    pub(crate) fn current(&self, authority: &Coordinator) -> Result<(), DocumentError> {
        let live = self
            .lifetime
            .upgrade()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        if !live {
            return Err(DocumentError::InvalidLocation);
        }
        let target = FolderMetadataTarget {
            session: self.owner.target.session,
            vault: self.owner.target.vault,
            resources: &[self.owner.target.resource],
        };
        let credential = authority
            .protected_mount_credential(self.owner.caller, target, self.collection())
            .map_err(DocumentError::Authority)?;
        if credential != self.owner.credential {
            return Err(DocumentError::InvalidLocation);
        }
        Ok(())
    }

    pub(crate) fn matches(&self, vault: VaultId, collection: [u8; 16]) -> bool {
        let bound = self.collection();
        (bound.vault, bound.collection) == (vault, collection)
    }

    pub(crate) fn capture(
        &self,
        authority: &Coordinator,
        route: &SharedFileRoute,
        deadline: Instant,
        limit: u32,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<HostedSnapshot, DocumentError> {
        self.current(authority)?;
        let mount = self.mount.upgrade().ok_or(DocumentError::InvalidLocation)?;
        let mut mount = mount.try_lock().map_err(|_| DocumentError::SaveBusy)?;
        if mount.stop_hold {
            return Err(DocumentError::SaveBusy);
        }
        let stage = CiphertextStage::create(&mount.staging)
            .map_err(vault_core::storage::sqlite::Error::Io)?;
        let check = || {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.current(authority)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            current()
        };
        let (_, store) = mount.folder.mounted_store();
        let (version, length, content) = route.capture(&store, limit, stage, check)?;
        Ok(HostedSnapshot {
            version,
            length,
            content,
            host_limit: MAX_EXTENDED_SHARED_BYTES,
        })
    }

    pub(crate) fn commit(
        &self,
        authority: &Coordinator,
        route: &SharedFileRoute,
        commit: StagedCommit,
        waiting: impl Fn() -> io::Result<()>,
    ) -> Result<SavedVersion, DocumentError> {
        let StagedCommit {
            permit,
            stage,
            length,
            deadline,
        } = commit;
        let document = self.document(route);
        permit
            .authorize(authority, document.caller, document.target)
            .map_err(DocumentError::Authority)?;
        self.current(authority)?;
        let mount = self.mount.upgrade().ok_or(DocumentError::InvalidLocation)?;
        let mut mount = mount.try_lock().map_err(|_| DocumentError::SaveBusy)?;
        if mount.stop_hold
            || mount.nodes.values().any(|node| {
                node.path.as_deref().is_some_and(|path| {
                    vault_protocol::document::edit_workspace::workspace_stream_key(path)
                        == vault_protocol::document::edit_workspace::workspace_stream_key(
                            &route.relative_path,
                        )
                })
            })
        {
            return Err(DocumentError::SaveBusy);
        }
        let stage = stage
            .finish()
            .map_err(vault_core::storage::sqlite::Error::Io)?;
        let check = || {
            if Instant::now() >= deadline {
                return Err(super::STATUS_ACCESS_DENIED);
            }
            self.current(authority)
                .map_err(|_| super::STATUS_ACCESS_DENIED)?;
            waiting().map_err(|_| super::STATUS_ACCESS_DENIED)
        };
        let mut input = CheckedRead {
            input: stage,
            current: check,
        };
        let (_, mut store) = mount.folder.mounted_store();
        route.publish(
            &mut store,
            permit.base(),
            length,
            &mut input,
            |write, prepared| {
                check().map_err(|_| {
                    DocumentError::Authority(crate::coordinator::Error::Unavailable)
                })?;
                permit.publish_mounted(authority, document, || write.publish(prepared))
            },
        )
    }
}
