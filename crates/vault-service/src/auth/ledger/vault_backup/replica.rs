//! The independent backup-host signer acknowledges verified local storage.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsHandle,
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};
use vault_core::storage::{
    sqlite::{CommitReplicator, ReplicaBinding, ReplicaError},
    sqlite_backup,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use crate::{
    ipc::windows::service_user_sid,
    sharing::WindowsBrokerSigningKey,
    windows_security::{
        Descriptor, create_service_directory, pin_directory, pin_service_directory,
    },
};

use super::{
    Error, backup,
    pull::{copy_component, expose, publish_at_backup_host, write_component},
};

pub(crate) const REPLICA_DATABASE: &str = "replica.db";
pub(crate) const REPLICA_BINDING: &str = "replica.binding";
pub(crate) const REPLICA_RECEIPT: &str = "replica.receipt";

pub(crate) struct EndpointReplica {
    pub queue: PathBuf,
    pub owner: String,
    pub reader: String,
    pub signer: VerifyingKey,
    pub wait: Duration,
}

impl CommitReplicator for EndpointReplica {
    fn confirm(
        &self,
        capture: &mut dyn FnMut(&Path) -> Result<ReplicaBinding, ReplicaError>,
    ) -> io::Result<ReplicaBinding> {
        let parent = self.queue.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _parent = pin_service_directory(parent, &self.owner)?;
        let directory_acl = Descriptor::backup_reader(&self.owner, &self.reader, true)?;
        match create_service_directory(&self.queue, &self.owner) {
            Ok(handle) => {
                drop(handle);
                expose(&self.queue, &directory_acl, FILE_ATTRIBUTE_DIRECTORY)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let queue = open_replica_queue(&self.queue, &directory_acl)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let id = format!("{:032x}", u128::from_be_bytes(nonce));
        let pending = self.queue.join(format!("{id}.pending"));
        let created = create_service_directory(&pending, &self.owner)?;
        let mut attempt = ReplicaAttempt(pending);
        drop(created);
        let binding = capture(&attempt.0.join(REPLICA_DATABASE))
            .map_err(|error| io::Error::other(format!("capture encrypted replica: {error:?}")))?;
        let file_acl = Descriptor::backup_reader(&self.owner, &self.reader, false)?;
        expose(&attempt.0.join(REPLICA_DATABASE), &file_acl, 0)?;
        let binding_path = attempt.0.join(REPLICA_BINDING);
        write_component(&binding_path, &binding.receipt_message())
            .map_err(|error| io::Error::other(format!("write replica binding: {error:?}")))?;
        expose(&binding_path, &file_acl, 0)?;
        let receipt_path = attempt.0.join(REPLICA_RECEIPT);
        let receipt_acl = Descriptor::replica_receipt_writer(&self.owner, &self.reader)?;
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&receipt_path)?,
        );
        expose(&receipt_path, &receipt_acl, 0)?;
        expose(&attempt.0, &directory_acl, FILE_ATTRIBUTE_DIRECTORY)?;
        let ready = self.queue.join(format!("{id}.ready"));
        crate::windows_security::rename_new_local_path(&attempt.0, &ready)?;
        attempt.0 = ready;
        let mut receipt = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(attempt.0.join(REPLICA_RECEIPT))?;
        let metadata = receipt.metadata()?;
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !receipt_acl.matches_explicit_allow_file(receipt.as_handle())?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        wait_for_receipt(&mut receipt, binding, &self.signer, self.wait)?;
        drop(queue);
        Ok(binding)
    }
}

fn open_replica_queue(path: &Path, descriptor: &Descriptor) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !descriptor.matches_explicit_allow_file(directory.as_handle())?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

struct ReplicaAttempt(PathBuf);

impl Drop for ReplicaAttempt {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_for_receipt(
    receipt: &mut File,
    binding: ReplicaBinding,
    signer: &VerifyingKey,
    wait: Duration,
) -> io::Result<()> {
    let start = Instant::now();
    let mut bytes = [0; 65];
    loop {
        receipt.rewind()?;
        let count = receipt.read(&mut bytes)?;
        if count >= 64 {
            if verify_receipt(binding, signer, &bytes[..count]) {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid replica receipt",
            ));
        }
        let remaining = wait.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "replica receipt timed out",
            ));
        }
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

pub fn provision_replica_signer(slot: [u8; 16]) -> io::Result<VerifyingKey> {
    let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
    WindowsBrokerSigningKey::provision_new(&owner, slot)
}

pub fn fetch_signed_replica(
    source: &Path,
    destination: &Path,
    slot: [u8; 16],
    public_key: &VerifyingKey,
    return_receipt: bool,
) -> Result<(), Error> {
    let owner = service_user_sid().map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let key = WindowsBrokerSigningKey::open(&owner, slot, public_key)?;
    let retained = retain_replica(source, destination, public_key, |message| key.sign(message));
    if !return_receipt {
        return retained;
    }
    match retained {
        Ok(()) => {}
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    return_retained_receipt(source, destination, public_key)
}

/// Stage only the independently confirmed and signed encrypted snapshot.
/// The recovery environment still authenticates the collection using its keys.
pub fn stage_replica_for_recovery(
    source: &Path,
    destination: &Path,
    public_key: &VerifyingKey,
    expected_binding_sha256: [u8; 32],
) -> Result<(), Error> {
    if !source.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let _source = pin_directory(source)?;
    let binding = read_binding(source)?;
    let message = binding.receipt_message();
    let digest: [u8; 32] = Sha256::digest(message).into();
    if digest != expected_binding_sha256 {
        return Err(Error::WrongCheckpoint);
    }
    let signature = read_verified_receipt(source, binding, public_key)?;
    publish_at_backup_host(destination, false, |stage| {
        copy_bound_database(source, stage, binding)?;
        write_component(&stage.join(REPLICA_BINDING), &message)?;
        write_component(&stage.join(REPLICA_RECEIPT), &signature)
    })
}

fn return_retained_receipt(
    source: &Path,
    destination: &Path,
    public_key: &VerifyingKey,
) -> Result<(), Error> {
    let _source = pin_directory(source)?;
    let _destination = pin_directory(destination)?;
    let binding = read_binding(source)?;
    if read_binding(destination)? != binding {
        return Err(Error::WrongCheckpoint);
    }
    let (size, digest) = sqlite_backup::fingerprint_database(
        backup::open_regular(&destination.join(REPLICA_DATABASE))?,
        Some(binding.bytes),
    )
    .map_err(Error::CollectionBackup)?;
    if size != binding.bytes || digest != binding.sha256 {
        return Err(Error::WrongCheckpoint);
    }
    let signature = read_verified_receipt(destination, binding, public_key)?;
    let mut return_to = OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(source.join(REPLICA_RECEIPT))?;
    let metadata = return_to.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    }
    return_to.set_len(0)?;
    return_to.write_all(&signature)?;
    Ok(())
}

pub(crate) fn verify_receipt(
    binding: ReplicaBinding,
    public_key: &VerifyingKey,
    signature: &[u8],
) -> bool {
    Signature::from_slice(signature).is_ok_and(|signature| {
        public_key
            .verify(&binding.receipt_message(), &signature)
            .is_ok()
    })
}

fn retain_replica(
    source: &Path,
    destination: &Path,
    public_key: &VerifyingKey,
    sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
) -> Result<(), Error> {
    if !source.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let _source = pin_directory(source)?;
    let binding = read_binding(source)?;
    let message = binding.receipt_message();
    publish_at_backup_host(destination, false, |stage| {
        copy_bound_database(source, stage, binding)?;
        write_component(&stage.join(REPLICA_BINDING), &message)?;
        let receipt = sign(&message)?;
        if !verify_receipt(binding, public_key, &receipt) {
            return Err(Error::WrongCheckpoint);
        }
        write_component(&stage.join(REPLICA_RECEIPT), &receipt)
    })
}

fn copy_bound_database(source: &Path, stage: &Path, binding: ReplicaBinding) -> Result<(), Error> {
    let database = stage.join(REPLICA_DATABASE);
    copy_component(
        &source.join(REPLICA_DATABASE),
        &database,
        Some(binding.sha256),
    )?;
    if fs::metadata(database)?.len() != binding.bytes {
        return Err(Error::WrongCheckpoint);
    }
    Ok(())
}

fn read_verified_receipt(
    archive: &Path,
    binding: ReplicaBinding,
    public_key: &VerifyingKey,
) -> Result<Vec<u8>, Error> {
    let mut signature = Vec::new();
    backup::open_regular(&archive.join(REPLICA_RECEIPT))?
        .take(65)
        .read_to_end(&mut signature)?;
    if !verify_receipt(binding, public_key, &signature) {
        return Err(Error::WrongCheckpoint);
    }
    Ok(signature)
}

fn read_binding(directory: &Path) -> Result<ReplicaBinding, Error> {
    let mut message = Vec::new();
    backup::open_regular(&directory.join(REPLICA_BINDING))?
        .take(ReplicaBinding::MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut message)?;
    ReplicaBinding::from_receipt_message(&message).ok_or(Error::InvalidManifest)
}

#[cfg(test)]
mod smb_fixture;

#[cfg(test)]
mod tests {
    use std::{cell::Cell, fs, path::PathBuf};

    use p256::ecdsa::{SigningKey, signature::Signer};
    use vault_core::storage::{envelope::CollectionIdentity, manifest::ManifestId, sqlite::Head};
    use vault_protocol::VaultId;

    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn replica_receipt_requires_a_retained_exact_copy_and_the_expected_signer() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-replica-receipt-{:032x}",
            u128::from_be_bytes(nonce)
        )));
        fs::create_dir(&root.0).unwrap();
        let source = root.0.join("source");
        let destination = root.0.join("retained");
        fs::create_dir(&source).unwrap();
        let bytes = b"synthetic encrypted replica";
        let binding = ReplicaBinding {
            scope: CollectionIdentity {
                vault: VaultId([1; 16]),
                collection: [2; 16],
                key_id: [3; 16],
            },
            head: Head {
                sequence: 4,
                root: ManifestId {
                    directory: [5; 16],
                    revision: [6; 16],
                },
            },
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        };
        fs::write(source.join(REPLICA_BINDING), binding.receipt_message()).unwrap();
        fs::write(source.join(REPLICA_DATABASE), b"substituted bytes").unwrap();
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let called = Cell::new(false);
        let sign = |message: &[u8]| {
            called.set(true);
            let signature: Signature = key.sign(message);
            Ok(signature.to_bytes().into())
        };
        assert!(matches!(
            retain_replica(&source, &destination, key.verifying_key(), sign),
            Err(Error::WrongCheckpoint)
        ));
        assert!(!called.get());
        assert!(!destination.exists());
        fs::write(source.join(REPLICA_DATABASE), bytes).unwrap();
        retain_replica(&source, &destination, key.verifying_key(), sign).unwrap();
        assert!(called.get());
        let receipt = fs::read(destination.join(REPLICA_RECEIPT)).unwrap();
        let actual = fs::read(destination.join(REPLICA_DATABASE)).unwrap();
        assert_eq!(actual, bytes);
        assert!(verify_receipt(binding, key.verifying_key(), &receipt));
        assert!(!verify_receipt(
            ReplicaBinding {
                bytes: 1,
                ..binding
            },
            key.verifying_key(),
            &receipt
        ));
        assert!(!verify_receipt(
            binding,
            SigningKey::from_slice(&[8; 32]).unwrap().verifying_key(),
            &receipt
        ));
        assert!(
            matches!(retain_replica(&source, &destination, key.verifying_key(), sign), Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            fs::read(destination.join(REPLICA_RECEIPT)).unwrap(),
            receipt
        );
        let restored = root.0.join("restore-stage");
        assert!(matches!(
            stage_replica_for_recovery(&destination, &restored, key.verifying_key(), [1; 32]),
            Err(Error::WrongCheckpoint)
        ));
        assert!(!restored.exists());
        let checkpoint = Sha256::digest(binding.receipt_message()).into();
        stage_replica_for_recovery(&destination, &restored, key.verifying_key(), checkpoint)
            .unwrap();
        assert_eq!(fs::read(restored.join(REPLICA_DATABASE)).unwrap(), bytes);
        fs::write(
            destination.join(REPLICA_DATABASE),
            b"corrupted retained file",
        )
        .unwrap();
        let rejected_stage = root.0.join("rejected-restore");
        assert!(matches!(
            stage_replica_for_recovery(
                &destination,
                &rejected_stage,
                key.verifying_key(),
                checkpoint
            ),
            Err(Error::WrongCheckpoint)
        ));
        assert!(!rejected_stage.exists());
    }

    #[test]
    fn endpoint_requires_the_signed_receipt_after_the_copy_is_retained() {
        let owner = service_user_sid().unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-replica-exchange-{:032x}",
            u128::from_be_bytes(nonce)
        )));
        drop(create_service_directory(&root.0, &owner).unwrap());
        let key = SigningKey::from_slice(&[9; 32]).unwrap();
        let queue = root.0.join("queue");
        let archive = root.0.join("retained");
        let bytes = b"synthetic encrypted database";
        let binding = ReplicaBinding {
            scope: CollectionIdentity {
                vault: VaultId([1; 16]),
                collection: [2; 16],
                key_id: [3; 16],
            },
            head: Head {
                sequence: 1,
                root: ManifestId {
                    directory: [4; 16],
                    revision: [5; 16],
                },
            },
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        };
        let mut endpoint = EndpointReplica {
            queue: queue.clone(),
            owner,
            reader: "S-1-5-21-31-32-33-2001".to_owned(),
            signer: *key.verifying_key(),
            wait: Duration::from_millis(25),
        };
        let mut capture = |database: &Path| {
            fs::write(database, bytes).map_err(ReplicaError::Io)?;
            Ok(binding)
        };
        let error = endpoint.confirm(&mut capture).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        assert_eq!(fs::read_dir(&queue).unwrap().count(), 0);
        endpoint.wait = Duration::from_secs(3);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let start = Instant::now();
                let ready = loop {
                    if let Some(path) = fs::read_dir(&queue)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .find(|path| path.extension().is_some_and(|ext| ext == "ready"))
                    {
                        break path;
                    }
                    assert!(start.elapsed() < Duration::from_secs(3));
                    thread::sleep(Duration::from_millis(10));
                };
                retain_replica(&ready, &archive, key.verifying_key(), |message| {
                    let signature: Signature = key.sign(message);
                    Ok(signature.to_bytes().into())
                })
                .unwrap();
                return_retained_receipt(&ready, &archive, key.verifying_key()).unwrap();
            });
            assert_eq!(endpoint.confirm(&mut capture).unwrap(), binding);
            worker.join().unwrap();
        });
        assert_eq!(fs::read(archive.join(REPLICA_DATABASE)).unwrap(), bytes);
        assert_eq!(fs::read_dir(&queue).unwrap().count(), 0);
    }
}
