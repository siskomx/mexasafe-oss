//! Installed independent audit custody role.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::windows::fs::OpenOptionsExt,
    path::PathBuf,
};

use vault_protocol::VaultId;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
};

use crate::{
    installed_policy::{hex_bytes, id, local_path},
    ipc::windows::service_user_sid,
    managed_audit::{Receiver, start_receiver},
    sharing::{HostEndpoint, HostListener},
    windows_security::{
        create_service_directory, mark_for_deletion, pin_fixed_ancestors, pin_service_directory,
    },
};

pub(super) const POLICY_PREFIX: &[u8] = b"MexasafeAuditReceiver\t";

pub(super) struct Policy {
    listen: SocketAddr,
    leaf: [u8; 32],
    directory: PathBuf,
    uploaders: BTreeMap<VaultId, [u8; 32]>,
}

impl Policy {
    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut lines = std::str::from_utf8(bytes).ok()?.lines();
        if lines.next()? != "MexasafeAuditReceiver\t1" {
            return None;
        }
        let mut listen = None;
        let mut leaf = None;
        let mut directory = None;
        let mut uploaders = BTreeMap::new();
        let mut digests = BTreeSet::new();
        for line in lines {
            let mut parts = line.split('\t');
            match (parts.next()?, parts.next()?, parts.next(), parts.next()) {
                ("listen", address, None, None) if listen.is_none() => {
                    let address: SocketAddr = address.parse().ok()?;
                    if address.port() == 0
                        || address.ip().is_unspecified()
                        || address.ip().is_multicast()
                        || address.ip() == Ipv4Addr::BROADCAST
                    {
                        return None;
                    }
                    listen = Some(address);
                }
                ("certificate", digest, None, None) if leaf.is_none() => {
                    leaf = Some(hex_bytes(digest)?);
                }
                ("archive", path, None, None) if directory.is_none() => {
                    directory = Some(local_path(path)?);
                }
                ("uploader", vault, Some(digest), None) => {
                    let digest = hex_bytes(digest)?;
                    if digest == [0; 32]
                        || !digests.insert(digest)
                        || uploaders.insert(VaultId(id(vault)?), digest).is_some()
                    {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let leaf = leaf?;
        if leaf == [0; 32] || uploaders.is_empty() {
            return None;
        }
        Some(Self {
            listen: listen?,
            leaf,
            directory: directory?,
            uploaders,
        })
    }

    pub(super) fn initialize(&self) -> io::Result<()> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let _endpoint = HostEndpoint::from_service_certificate(&owner, self.leaf)?;
        let _ancestors = pin_fixed_ancestors(&self.directory)?;
        let _directory = match create_service_directory(&self.directory, &owner) {
            Ok(directory) => Some(directory),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
            Err(error) => return Err(error),
        };
        let _pinned = pin_service_directory(&self.directory, &owner)?;
        Receiver::create(&self.directory.join("audit-archive.db"))
            .map(drop)
            .map_err(archive_error)
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        HostEndpoint::from_service_certificate(&owner, self.leaf)?;
        let _directory = pin_service_directory(&self.directory, &owner)?;
        self.open_archive().map(drop)
    }

    pub(super) fn start(self) -> io::Result<HostListener> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let endpoint = HostEndpoint::from_service_certificate(&owner, self.leaf)?;
        let directory = pin_service_directory(&self.directory, &owner)?;
        let receiver = self.open_archive()?.with_directory_pin(directory);
        let socket = TcpListener::bind(self.listen)?;
        start_receiver(socket, endpoint, receiver, self.uploaders)
            .map_err(|_| io::Error::other("managed audit receiver could not start"))
    }

    pub(super) fn export_segment(&self, vault: VaultId, previous: i64) -> io::Result<()> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let directory = pin_service_directory(&self.directory, &owner)?;
        let body = self
            .open_archive()?
            .segment(vault, previous)
            .map_err(archive_error)?
            .ok_or(io::ErrorKind::NotFound)?;
        let name = format!(
            "audit-segment-{:032x}-{previous}.sealed",
            u128::from_be_bytes(vault.0)
        );
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let stage = self.directory.join(format!(
            "audit-segment-{:032x}.tmp",
            u128::from_le_bytes(nonce)
        ));
        let mut stage = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(stage)?;
        let publication = (|| {
            stage.write_all(&body)?;
            stage.sync_all()?;
            directory.rename_file_into(&stage, &name)
        })();
        if publication.is_err() {
            let _ = mark_for_deletion(&stage);
        }
        publication?;
        stage.sync_all()
    }

    fn open_archive(&self) -> io::Result<Receiver> {
        Receiver::open(&self.directory.join("audit-archive.db")).map_err(archive_error)
    }
}

fn archive_error(error: crate::managed_audit::Error) -> io::Error {
    match error {
        crate::managed_audit::Error::Io(error) => error,
        crate::managed_audit::Error::UnknownVault => io::ErrorKind::NotFound.into(),
        _ => io::Error::other("managed audit archive could not be opened or initialized"),
    }
}
