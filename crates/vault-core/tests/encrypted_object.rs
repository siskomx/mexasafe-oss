use vault_core::storage::object::{
    CHUNK_BYTES, Error, MAX_OBJECT_BYTES, ObjectIdentity, SealedUpload, VersionId, open, seal,
};
use vault_protocol::{ResourceId, VaultId};

const ID: ObjectIdentity = ObjectIdentity {
    vault: VaultId([1; 16]),
    object: ResourceId([2; 16]),
    version: VersionId([3; 16]),
};

#[test]
fn round_trips_empty_and_multichunk_objects_with_fresh_keys() {
    for content in [vec![], vec![0xa5; CHUNK_BYTES * 2 + 5]] {
        let length = content.len() as u64;
        let mut first = Vec::new();
        let key = seal(ID, length, content.as_slice(), &mut first).unwrap();
        let mut second = Vec::new();
        let other_key = seal(ID, length, content.as_slice(), &mut second).unwrap();
        assert!(key.wrapping_material() != other_key.wrapping_material());
        assert_ne!(first, second);

        let mut output = Vec::new();
        open(ID, length, &key, first.as_slice(), &mut output).unwrap();
        assert_eq!(output, content);
        assert!(matches!(
            open(ID, length, &other_key, first.as_slice(), std::io::sink()),
            Err(Error::Authentication)
        ));
    }
}

#[test]
fn partial_stage_write_cannot_retry_the_same_seal() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

    struct Fault(Cursor<Vec<u8>>);
    impl Read for Fault {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(buffer)
        }
    }
    impl Seek for Fault {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.0.seek(position)
        }
    }
    impl Write for Fault {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let left = 20usize.saturating_sub(self.0.position() as usize);
            if left == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.0.write(&bytes[..bytes.len().min(left)])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut stage = SealedUpload::begin(ID, 8, Fault(Cursor::new(Vec::new()))).unwrap();
    assert!(matches!(stage.append(b"12345678"), Err(Error::Io(_))));
    assert!(matches!(stage.append(b""), Err(Error::InvalidLength)));
    assert!(matches!(stage.finish(), Err(Error::InvalidLength)));
}

#[test]
fn each_chunk_binds_trusted_object_identity_and_position() {
    let mut content = vec![42; 2 * CHUNK_BYTES];
    content[CHUNK_BYTES..].fill(43);
    let length = content.len() as u64;
    let mut ciphertext = Vec::new();
    let key = seal(ID, length, content.as_slice(), &mut ciphertext).unwrap();

    for wrong in [
        ObjectIdentity {
            vault: VaultId([9; 16]),
            ..ID
        },
        ObjectIdentity {
            object: ResourceId([9; 16]),
            ..ID
        },
        ObjectIdentity {
            version: VersionId([9; 16]),
            ..ID
        },
    ] {
        let mut output = Vec::new();
        assert!(matches!(
            open(wrong, length, &key, ciphertext.as_slice(), &mut output),
            Err(Error::Authentication)
        ));
        assert!(output.is_empty());
    }

    let (first, second) = ciphertext[16..].split_at_mut(CHUNK_BYTES + 16);
    first.swap_with_slice(second);
    let mut output = Vec::new();
    assert!(matches!(
        open(ID, length, &key, ciphertext.as_slice(), &mut output),
        Err(Error::Authentication)
    ));
    assert!(output.is_empty());
}

#[test]
fn corruption_truncation_trailing_bytes_and_bad_headers_are_rejected() {
    let mut ciphertext = Vec::new();
    let key = seal(ID, 3, &b"abc"[..], &mut ciphertext).unwrap();
    let read = |input: &[u8]| open(ID, 3, &key, input, std::io::sink());
    assert!(matches!(
        read(&ciphertext[..ciphertext.len() - 1]),
        Err(Error::InvalidLength)
    ));
    let mut extra = ciphertext.clone();
    extra.push(0);
    assert!(matches!(read(&extra), Err(Error::InvalidLength)));
    let mut bad_version = ciphertext.clone();
    bad_version[6] = 2;
    assert!(matches!(read(&bad_version), Err(Error::InvalidHeader)));
    ciphertext[16] ^= 1;
    assert!(matches!(read(&ciphertext), Err(Error::Authentication)));
    assert!(matches!(
        open(ID, 2, &key, ciphertext.as_slice(), std::io::sink()),
        Err(Error::InvalidHeader)
    ));
}

#[test]
fn sealing_rejects_length_mismatch_and_limits() {
    for declared in [2, 4, MAX_OBJECT_BYTES + 1] {
        assert!(matches!(
            seal(ID, declared, &b"abc"[..], std::io::sink()),
            Err(Error::InvalidLength)
        ));
    }
}
