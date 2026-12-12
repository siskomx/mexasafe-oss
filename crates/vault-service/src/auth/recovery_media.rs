//! Read and verify the encrypted recovery artifact for trusted management.

use std::io::{self, Read};

use vault_core::storage::envelope::{
    self, RecipientIdentity,
    recovery::{PACKAGE_BYTES, PackageKey, UnlockedPackage},
};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::read_backup_material;
#[cfg(windows)]
pub use windows::{
    backup_seal_material, generate_offline_unlock_key, open_offline_package,
    prepare_offline_package, read_package, verify_offline_package, write_new_package,
};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidLength,
    Envelope(envelope::Error),
    #[cfg(windows)]
    InvalidPath,
    #[cfg(windows)]
    UntrustedFile,
    #[cfg(windows)]
    ReadbackMismatch,
}

fn read_bytes(mut reader: impl Read) -> Result<[u8; PACKAGE_BYTES], Error> {
    let mut bytes = [0; PACKAGE_BYTES];
    reader.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::InvalidLength
        } else {
            Error::Io(error)
        }
    })?;
    match reader.read_exact(&mut [0]) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(bytes),
        Err(error) => Err(Error::Io(error)),
        Ok(()) => Err(Error::InvalidLength),
    }
}

pub(super) fn read_verified(
    reader: impl Read,
    key: &PackageKey,
    recipient: RecipientIdentity,
) -> Result<UnlockedPackage, Error> {
    key.unlock(recipient, &read_bytes(reader)?)
        .map_err(Error::Envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{policy::PrincipalId, storage::envelope::RecipientKind};
    use vault_protocol::VaultId;

    #[test]
    fn recovery_file_requires_exact_length_and_authenticated_binding() {
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Recovery,
        };
        let key = PackageKey::generate().unwrap();
        let bytes = key.create(recipient).unwrap();
        assert_eq!(
            read_verified(bytes.as_slice(), &key, recipient)
                .unwrap()
                .recipient_key()
                .identity(),
            recipient
        );
        assert!(matches!(
            read_verified(&bytes[..PACKAGE_BYTES - 1], &key, recipient),
            Err(Error::InvalidLength)
        ));
        let trailing = [bytes.as_slice(), &[0]].concat();
        assert!(matches!(
            read_verified(trailing.as_slice(), &key, recipient),
            Err(Error::InvalidLength)
        ));
        assert!(matches!(
            read_verified(
                bytes.as_slice(),
                &key,
                RecipientIdentity {
                    record_id: [5; 16],
                    ..recipient
                },
            ),
            Err(Error::Envelope(_))
        ));
        let mut damaged = bytes;
        damaged[PACKAGE_BYTES - 1] ^= 1;
        assert!(matches!(
            read_verified(damaged.as_slice(), &key, recipient),
            Err(Error::Envelope(_))
        ));
    }
}
