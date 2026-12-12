//! Fixed-size compatibility check for the shared-vault transport.

pub mod account;
pub mod broker_proof;
pub mod document;
pub mod enrollment;
pub mod lease;
pub mod protected_folder_evidence;
pub mod reader_evidence;
pub mod recipient;
pub mod save;
pub mod snapshot;

const VERSION: u16 = 1;
const MAGIC: [u8; 4] = *b"MXSH";
pub const PREFACE_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPreface,
    UnsupportedVersion,
}

pub const HELLO: [u8; PREFACE_BYTES] = preface(1, VERSION, 0);
pub const ACCEPTED: [u8; PREFACE_BYTES] = preface(2, VERSION, 0);
pub const UNSUPPORTED: [u8; PREFACE_BYTES] = preface(2, VERSION, 1);

const fn preface(kind: u8, version: u16, status: u8) -> [u8; PREFACE_BYTES] {
    let [lo, hi] = version.to_le_bytes();
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], kind, lo, hi, status]
}

pub fn check_hello(input: &[u8]) -> Result<(), Error> {
    let Ok([a, b, c, d, 1, lo, hi, 0]) = <[u8; PREFACE_BYTES]>::try_from(input) else {
        return Err(Error::InvalidPreface);
    };
    if [a, b, c, d] != MAGIC {
        return Err(Error::InvalidPreface);
    }
    if u16::from_le_bytes([lo, hi]) != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    Ok(())
}

pub fn check_reply(input: &[u8]) -> Result<(), Error> {
    let Ok([a, b, c, d, 2, lo, hi, status @ (0 | 1)]) = <[u8; PREFACE_BYTES]>::try_from(input)
    else {
        return Err(Error::InvalidPreface);
    };
    if [a, b, c, d] != MAGIC {
        return Err(Error::InvalidPreface);
    }
    if status == 1 || u16::from_le_bytes([lo, hi]) != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_prefaces_are_role_separated_and_versioned() {
        assert_eq!(check_hello(&HELLO), Ok(()));
        assert_eq!(check_reply(&ACCEPTED), Ok(()));
        assert_eq!(check_hello(&ACCEPTED), Err(Error::InvalidPreface));
        assert_eq!(check_reply(&HELLO), Err(Error::InvalidPreface));
        assert_eq!(
            check_hello(&preface(1, 2, 0)),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(check_reply(&UNSUPPORTED), Err(Error::UnsupportedVersion));
        assert_eq!(
            check_reply(&preface(2, 2, 0)),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(check_hello(&HELLO[..7]), Err(Error::InvalidPreface));
        assert_eq!(check_reply(&[0; 9]), Err(Error::InvalidPreface));
    }
}
