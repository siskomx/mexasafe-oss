//! User-scoped DPAPI key protection for the dedicated service account.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
};

use vault_protocol::VaultId;
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree},
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_SHARE_READ, OPEN_EXISTING,
    },
};
use zeroize::{Zeroize, Zeroizing};

use super::{Ledger, LedgerKey};
use crate::{
    ipc::windows,
    windows_security::{Descriptor, create_service_directory, wide_local_path},
};

const KEY_FILE: &str = "enrollment.key";
const DATABASE: &str = "enrollment.db";
const HEADER: [u8; 8] = *b"MXDPAPI\x01";
const MAX_BLOB_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Identity(windows::Error),
    Ledger(super::Error),
    Entropy(getrandom::Error),
    InvalidPath,
    InvalidBlob,
    UntrustedFile,
    ExistingLedger,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Explicit installer bootstrap. Create the configured directory as the
/// service account with an inheritable protected DACL. Its parent must be
/// controlled by the installer. An existing directory is never reused.
pub fn provision_new_directory(directory: &Path, vault: VaultId) -> Result<(), Error> {
    let owner = windows::service_user_sid().map_err(Error::Identity)?;
    let _directory =
        create_service_directory(directory, &owner).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => Error::InvalidPath,
            io::ErrorKind::PermissionDenied if error.raw_os_error().is_none() => {
                Error::UntrustedFile
            }
            _ => Error::Io(error),
        })?;
    drop(provision(directory, vault)?);
    Ok(())
}

/// Provision under the actual service identity in an installer-protected
/// directory. No existing key or database is overwritten.
pub fn provision(directory: &Path, vault: VaultId) -> Result<Ledger, Error> {
    require_directory(directory)?;
    let ledger_path = directory.join(DATABASE);
    if ledger_path.try_exists()? {
        return Err(Error::ExistingLedger);
    }
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(secret.as_mut()).map_err(Error::Entropy)?;
    write_key(directory, vault, &mut secret)?;
    Ledger::create(
        &ledger_path,
        LedgerKey::from_protected_storage(vault, secret),
    )
    .map_err(Error::Ledger)
}

/// Called only for a freshly produced restore whose credential locks have
/// committed and whose staging parent is pinned by the restore coordinator.
pub(super) fn bind_staged_ledger(directory: &Path, mut key: LedgerKey) -> Result<(), Error> {
    require_directory(directory)?;
    write_key(directory, key.vault, &mut key.bytes)?;
    drop(open(directory, key.vault)?);
    Ok(())
}

fn write_key(directory: &Path, vault: VaultId, key: &mut [u8; 32]) -> Result<(), Error> {
    write_protected_file(&directory.join(KEY_FILE), &HEADER, &context(vault), key)
}

/// Open an existing ledger. Missing or unauthenticatable key material is a
/// failure and never triggers provisioning.
pub fn open(directory: &Path, vault: VaultId) -> Result<Ledger, Error> {
    require_directory(directory)?;
    // The service can check the ledger on multiple threads. Share reads only.
    let key_file = open_key_file(
        &directory.join(KEY_FILE),
        &expected_security()?,
        FILE_SHARE_READ,
    )?;
    let protected = read_protected_blob(key_file, &HEADER, &context(vault), 32)?;
    if protected.len() != 32 {
        return Err(Error::InvalidBlob);
    }
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(&protected);
    Ledger::open(
        &directory.join(DATABASE),
        LedgerKey::from_protected_storage(vault, secret),
    )
    .map_err(Error::Ledger)
}

/// Create a new service-owned DPAPI file after the caller pins its directory.
pub(crate) fn write_protected_file(
    path: &Path,
    header: &[u8; 8],
    entropy: &[u8; 32],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    let descriptor = expected_security()?;
    let protected = protect(entropy, plaintext)?;
    let mut file = new_key_file(path, &descriptor)?;
    file.write_all(header)?;
    file.write_all(protected.bytes()?)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn read_protected_file(
    path: &Path,
    header: &[u8; 8],
    entropy: &[u8; 32],
    max_plaintext: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let protected = open_key_file(path, &expected_security()?, 0)?;
    read_protected_blob(protected, header, entropy, max_plaintext)
}

fn read_protected_blob(
    protected: File,
    header: &[u8; 8],
    entropy: &[u8; 32],
    max_plaintext: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Vec::new();
    protected
        .take((header.len() + MAX_BLOB_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if !bytes.starts_with(header) {
        return Err(Error::InvalidBlob);
    }
    let ciphertext = &mut bytes[header.len()..];
    let plaintext = unprotect(entropy, ciphertext)?;
    let bytes = plaintext.bytes()?;
    if bytes.len() > max_plaintext {
        return Err(Error::InvalidBlob);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

pub(crate) fn read_private_material(
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let descriptor = expected_security()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(maximum + 1));
    open_key_file(path, &descriptor, 0)?
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(Error::InvalidBlob);
    }
    Ok(bytes)
}

fn expected_security() -> Result<Descriptor, Error> {
    let owner = windows::service_user_sid().map_err(Error::Identity)?;
    Ok(Descriptor::service_owned(&owner, FILE_ALL_ACCESS)?)
}

fn require_directory(path: &Path) -> Result<(), Error> {
    local_filename(path)?;
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

fn new_key_file(path: &Path, descriptor: &Descriptor) -> Result<File, Error> {
    let wide = local_filename(path)?;
    let attributes = descriptor.attributes();
    // SAFETY: the terminated path and attributes remain valid during the
    // synchronous exclusive creation. The resulting handle is non-inheritable.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_ALL_ACCESS,
            0,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    validated_file(raw, descriptor)
}

fn open_key_file(path: &Path, descriptor: &Descriptor, share: u32) -> Result<File, Error> {
    let wide = local_filename(path)?;
    // SAFETY: the terminated path stays live. Open the leaf itself rather
    // than following a reparse point. File access includes READ_CONTROL.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            share,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    validated_file(raw, descriptor)
}

fn validated_file(raw: HANDLE, descriptor: &Descriptor) -> Result<File, Error> {
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: a successful CreateFileW supplied a new owned handle.
    let file = unsafe { OwnedHandle::from_raw_handle(raw) };
    if !descriptor.matches_file(file.as_handle(), 0)? {
        return Err(Error::UntrustedFile);
    }
    Ok(File::from(file))
}

fn local_filename(path: &Path) -> Result<Vec<u16>, Error> {
    wide_local_path(path).map_err(|_| Error::InvalidPath)
}

fn protect(entropy: &[u8; 32], key: &mut [u8]) -> Result<NativeData, Error> {
    if key.is_empty() || key.len() > MAX_BLOB_BYTES {
        return Err(Error::InvalidBlob);
    }
    let mut entropy = *entropy;
    let entropy = blob(&mut entropy);
    let mut output = NativeData::new(false);
    // SAFETY: DPAPI borrows the input and entropy buffers and allocates its
    // own output. UI is prohibited and protection is scoped to this user.
    let ok = unsafe {
        CryptProtectData(
            &blob(key),
            null(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.data,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    output.bytes()?;
    Ok(output)
}

fn unprotect(entropy: &[u8; 32], protected: &mut [u8]) -> Result<NativeData, Error> {
    if protected.is_empty() || protected.len() > MAX_BLOB_BYTES {
        return Err(Error::InvalidBlob);
    }
    let mut entropy = *entropy;
    let entropy = blob(&mut entropy);
    let mut output = NativeData::new(true);
    // SAFETY: DPAPI borrows both valid input buffers and returns a separate
    // LocalAlloc allocation. No UI or description output is requested.
    let ok = unsafe {
        CryptUnprotectData(
            &blob(protected),
            null_mut(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.data,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    output.bytes()?;
    Ok(output)
}

fn context(vault: VaultId) -> [u8; 32] {
    let mut buffer = [0; 32];
    buffer[..16].copy_from_slice(b"MX-ledger-key-v1");
    buffer[16..].copy_from_slice(&vault.0);
    buffer
}

fn blob(bytes: &mut [u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_mut_ptr(),
    }
}

struct NativeData {
    data: CRYPT_INTEGER_BLOB,
    plaintext: bool,
}

impl NativeData {
    fn new(plaintext: bool) -> Self {
        Self {
            data: CRYPT_INTEGER_BLOB::default(),
            plaintext,
        }
    }

    fn bytes(&self) -> Result<&[u8], Error> {
        let size = self.data.cbData as usize;
        if self.data.pbData.is_null() || size == 0 || size > MAX_BLOB_BYTES {
            return Err(Error::InvalidBlob);
        }
        // SAFETY: the API returned a valid allocation of this size. The
        // result cannot outlive the owner.
        Ok(unsafe { std::slice::from_raw_parts(self.data.pbData, size) })
    }
}

impl Drop for NativeData {
    fn drop(&mut self) {
        if self.data.pbData.is_null() {
            return;
        }
        if self.plaintext && self.data.cbData != 0 {
            // SAFETY: DPAPI owns the allocation size it returned, and this
            // guard has exclusive access before it releases the memory.
            unsafe {
                std::slice::from_raw_parts_mut(self.data.pbData, self.data.cbData as usize)
                    .zeroize();
            }
        }
        // SAFETY: the DPAPI allocation is released exactly once with LocalFree.
        unsafe { LocalFree(self.data.pbData.cast()) };
    }
}

#[cfg(test)]
mod restore_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dpapi_blob_opens_only_in_its_vault_context() {
        let entropy = context(VaultId([1; 16]));
        let mut secret = Zeroizing::new([2; 32]);
        let protected = protect(&entropy, &mut secret[..]).unwrap();
        let mut bytes = protected.bytes().unwrap().to_vec();
        let recovered = unprotect(&entropy, &mut bytes).unwrap();
        assert_eq!(recovered.bytes().unwrap(), &secret[..]);
        assert!(matches!(
            unprotect(&context(VaultId([3; 16])), &mut bytes),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn postgres_login_import_is_exclusive_and_bound_to_the_exact_access_scope() {
        use crate::databases::{
            ConfiguredDatabase,
            postgres::{
                config::{ConfiguredLogin, ConfiguredServer, LoginScope},
                windows_credentials::{load, seal_login},
            },
        };
        use vault_core::storage::envelope::CollectionIdentity;
        use vault_protocol::{ProfileId, ResourceId, database::Access};

        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-pg-dpapi-{:032x}",
            u128::from_le_bytes(nonce)
        )));
        let owner = windows::service_user_sid().unwrap();
        let _directory = create_service_directory(&scratch.0, &owner).unwrap();
        let source = scratch.0.join("staged.bin");
        let destination = scratch.0.join("credential");
        let synthetic = b"synthetic-test-password";
        {
            let mut file = new_key_file(&source, &expected_security().unwrap()).unwrap();
            file.write_all(synthetic).unwrap();
            file.sync_all().unwrap();
        }
        let mut server = ConfiguredServer {
            database: ConfiguredDatabase {
                collection: CollectionIdentity {
                    vault: VaultId([1; 16]),
                    collection: [2; 16],
                    key_id: [3; 16],
                },
                connector: ProfileId([4; 16]),
                label: "Synthetic database".into(),
            },
            resource: ResourceId([5; 16]),
            host: "pg.example.invalid".into(),
            port: 5432,
            name: "synthetic".into(),
            trusted_ca_der: Vec::new(),
            logins: [
                Some(ConfiguredLogin {
                    user: "synthetic_reader".into(),
                    credential_directory: destination.clone(),
                    import_source: Some(source.clone()),
                }),
                None,
                None,
                None,
                None,
            ],
        };
        let scope = LoginScope::Connector(Access::Read);
        assert!(load(&server, scope).is_err());
        seal_login(&server, scope).unwrap();
        assert!(seal_login(&server, scope).is_err());
        let loaded = load(&server, scope).unwrap();
        assert!(loaded.endpoint().password == synthetic);
        drop(loaded);
        assert!(source.is_file());
        let stored = fs::read(destination.join("postgres.login")).unwrap();
        assert!(
            !stored
                .windows(synthetic.len())
                .any(|bytes| bytes == synthetic)
        );
        server.logins.swap(0, 1);
        assert!(load(&server, LoginScope::Connector(Access::Write)).is_err());
        server.logins.swap(0, 1);
        server.logins.swap(0, 3);
        assert!(load(&server, LoginScope::Backup).is_err());
        server.logins[3].as_mut().unwrap().credential_directory = scratch.0.join("backup");
        seal_login(&server, LoginScope::Backup).unwrap();
        assert!(
            load(&server, LoginScope::Backup)
                .unwrap()
                .endpoint()
                .password
                == synthetic
        );
        server.logins.swap(0, 3);
        assert!(load(&server, scope).is_err());
        server.logins.swap(0, 3);
        server.logins.swap(3, 4);
        assert!(load(&server, LoginScope::Restore).is_err());
        server.logins[4].as_mut().unwrap().credential_directory = scratch.0.join("restore");
        seal_login(&server, LoginScope::Restore).unwrap();
        assert!(
            load(&server, LoginScope::Restore)
                .unwrap()
                .endpoint()
                .password
                == synthetic
        );
        server.logins.swap(3, 4);
        assert!(load(&server, LoginScope::Backup).is_err());
        server.logins.swap(3, 4);
        server.port = 5433;
        assert!(load(&server, LoginScope::Restore).is_err());
    }

    #[test]
    fn ledger_key_provisions_exclusively_and_missing_key_cannot_regenerate_it() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-dpapi-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        let dir = Scratch(path);
        let vault = VaultId([4; 16]);
        assert!(open(&dir.0, vault).is_err());
        assert!(!dir.0.join(KEY_FILE).exists());
        let destination = dir.0.join("vault-ledger");
        provision_new_directory(&destination, vault).unwrap();
        drop(open(&destination, vault).unwrap());
        assert!(provision_new_directory(&destination, vault).is_err());
        assert!(matches!(
            provision(&destination, vault),
            Err(Error::ExistingLedger)
        ));
        fs::remove_file(destination.join(KEY_FILE)).unwrap();
        assert!(open(&destination, vault).is_err());
        assert!(provision_new_directory(&destination, vault).is_err());
        assert!(matches!(
            provision(&destination, vault),
            Err(Error::ExistingLedger)
        ));
        assert!(!destination.join(KEY_FILE).exists());
        assert!(destination.join(DATABASE).is_file());
    }

    #[test]
    fn ledger_key_allows_concurrent_reads_and_denies_write_and_delete_handles() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::ERROR_SHARING_VIOLATION,
            Storage::FileSystem::{DELETE, FILE_SHARE_DELETE, FILE_SHARE_WRITE, FILE_WRITE_DATA},
        };

        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-shared-ledger-key-{:032x}",
            u128::from_le_bytes(nonce)
        )));
        let vault = VaultId([4; 16]);
        provision_new_directory(&scratch.0, vault).unwrap();
        let key_path = scratch.0.join(KEY_FILE);
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&key_path)
            .unwrap();
        drop(open(&scratch.0, vault).unwrap());
        let service_reader =
            open_key_file(&key_path, &expected_security().unwrap(), FILE_SHARE_READ).unwrap();
        drop(reader);

        for access in [FILE_WRITE_DATA, DELETE] {
            let error = fs::OpenOptions::new()
                .access_mode(access)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(&key_path)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
        }
        drop(service_reader);
    }

    #[test]
    fn restored_ledger_rebinds_to_the_destination_dpapi_context_once() {
        use super::super::vault_backup;
        use vault_core::{
            policy::PrincipalId,
            storage::envelope::{RecipientIdentity, RecipientKind, RecoverySecret},
        };

        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-dpapi-restore-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let owner = windows::service_user_sid().unwrap();
        drop(create_service_directory(&path, &owner).unwrap());
        let scratch = Scratch(path);
        let vault = VaultId([7; 16]);
        let ledger = Ledger::create(
            &scratch.0.join("source.db"),
            LedgerKey::from_protected_storage(vault, Zeroizing::new([8; 32])),
        )
        .unwrap();
        let custodian = RecoverySecret::generate()
            .unwrap()
            .recipient_key(RecipientIdentity {
                vault,
                kind: RecipientKind::Recovery,
                principal: PrincipalId([9; 16]),
                record_id: [10; 16],
                key_id: [11; 16],
            })
            .unwrap();
        let source = scratch.0.join("backup");
        let checkpoint = ledger.backup_vault(&source, &custodian, &[]).unwrap();
        let stage = scratch.0.join("new-vault");
        let wrong = vault_backup::RestoreReview::new(vault_backup::Checkpoint([0; 32]));
        let review = vault_backup::RestoreReview::new(checkpoint);
        assert!(matches!(
            vault_backup::stage_restore_for_service(
                &source,
                &stage,
                vault,
                &custodian,
                &wrong,
                |_| None
            ),
            Err(vault_backup::Error::WrongCheckpoint)
        ));
        assert!(!stage.exists());
        vault_backup::stage_restore_for_service(
            &source,
            &stage,
            vault,
            &custodian,
            &review,
            |_| None,
        )
        .unwrap();
        let restored = stage.join("ledger");
        drop(crate::windows_security::open_service_directory(&stage, &owner).unwrap());
        drop(crate::windows_security::open_service_directory(&restored, &owner).unwrap());
        let reopened = open(&restored, vault).unwrap();
        assert!(
            reopened
                .restored_collections(&stage, &review)
                .unwrap()
                .is_empty()
        );
        drop(reopened);
        assert!(open(&restored, VaultId([12; 16])).is_err());
        assert!(stage.join("restore.receipt").is_file());
        assert!(
            vault_backup::stage_restore_for_service(
                &source,
                &stage,
                vault,
                &custodian,
                &review,
                |_| None
            )
            .is_err()
        );
        drop(open(&restored, vault).unwrap());
    }
}
