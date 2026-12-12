//! Exact image verification for approved program profiles.

use std::io::{self, Read};

use sha2::{Digest, Sha256};

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum CodePolicy {
    #[default]
    Default,
    NoDynamicCode,
    MicrosoftSignedModules,
    NoDynamicCodeAndMicrosoftSignedModules,
}

#[cfg(windows)]
impl CodePolicy {
    pub(crate) fn blocks_dynamic_code(self) -> bool {
        matches!(
            self,
            Self::NoDynamicCode | Self::NoDynamicCodeAndMicrosoftSignedModules
        )
    }

    pub(crate) fn requires_microsoft_signatures(self) -> bool {
        matches!(
            self,
            Self::MicrosoftSignedModules | Self::NoDynamicCodeAndMicrosoftSignedModules
        )
    }
}

pub(crate) fn matches_digest(bytes: impl Read, expected: [u8; 32]) -> io::Result<bool> {
    Ok(sha256(bytes)? == expected)
}

pub(crate) fn sha256(mut bytes: impl Read) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let read = bytes.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hash.finalize().into())
}
