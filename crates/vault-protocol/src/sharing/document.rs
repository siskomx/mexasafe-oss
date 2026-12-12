//! A recipient's requested scope for a shared document. The host validates it.

use crate::{
    ProfileId, ResourceId, VaultId,
    broker::{Mode, resources},
    wire,
};

const OPEN: &[u8; 5] = b"MXSD\x01";
pub const OPEN_BYTES: usize = 5 + 16 * 3 + 1;
pub const REQUEST_HEADER_BYTES: usize = wire::HEADER;
pub const MAX_REQUEST_BYTES: usize = if OPEN_BYTES > resources::SHARED_REQUEST_BYTES {
    OPEN_BYTES
} else {
    resources::SHARED_REQUEST_BYTES
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    ResourcePage,
    Open,
}

impl RequestKind {
    pub fn from_header(header: &[u8; REQUEST_HEADER_BYTES]) -> Option<Self> {
        if header.starts_with(OPEN) {
            return Some(Self::Open);
        }
        resources::is_shared_request_header(header).then_some(Self::ResourcePage)
    }

    pub const fn frame_bytes(self) -> usize {
        match self {
            Self::ResourcePage => resources::SHARED_REQUEST_BYTES,
            Self::Open => OPEN_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidScope;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub mode: Mode,
}

impl Open {
    pub fn encode(self) -> Result<[u8; OPEN_BYTES], InvalidScope> {
        self.validate()?;
        let mut frame = [0; OPEN_BYTES];
        frame[..5].copy_from_slice(OPEN);
        frame[5..21].copy_from_slice(&self.vault.0);
        frame[21..37].copy_from_slice(&self.resource.0);
        frame[37..53].copy_from_slice(&self.profile.0);
        frame[53] = match self.mode {
            Mode::View => 1,
            Mode::Edit => 2,
        };
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidScope> {
        let frame: &[u8; OPEN_BYTES] = frame.try_into().map_err(|_| InvalidScope)?;
        if &frame[..5] != OPEN {
            return Err(InvalidScope);
        }
        let scope = Self {
            vault: VaultId(frame[5..21].try_into().map_err(|_| InvalidScope)?),
            resource: ResourceId(frame[21..37].try_into().map_err(|_| InvalidScope)?),
            profile: ProfileId(frame[37..53].try_into().map_err(|_| InvalidScope)?),
            mode: match frame[53] {
                1 => Mode::View,
                2 => Mode::Edit,
                _ => return Err(InvalidScope),
            },
        };
        scope.validate()?;
        Ok(scope)
    }

    fn validate(self) -> Result<(), InvalidScope> {
        if [self.vault.0, self.resource.0, self.profile.0].contains(&[0; 16]) {
            return Err(InvalidScope);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_headers_choose_one_bounded_frame_size() {
        let open = Open {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::View,
        }
        .encode()
        .unwrap();
        let request = resources::Request {
            vault: VaultId([1; 16]),
            after: None,
        };
        let page = request.encode_shared(crate::RequestId([2; 16]));
        for (frame, expected) in [
            (open.as_slice(), RequestKind::Open),
            (page.as_slice(), RequestKind::ResourcePage),
        ] {
            let header = frame[..REQUEST_HEADER_BYTES].try_into().unwrap();
            assert_eq!(RequestKind::from_header(header), Some(expected));
            assert_eq!(expected.frame_bytes(), frame.len());
        }
        let local = request.encode(crate::RequestId([2; 16]));
        assert_eq!(
            RequestKind::from_header(local[..REQUEST_HEADER_BYTES].try_into().unwrap()),
            None
        );
        assert_eq!(RequestKind::from_header(&[0; REQUEST_HEADER_BYTES]), None);
    }

    #[test]
    fn shared_open_requires_exact_nonzero_ids_mode_and_framing() {
        let view = Open {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::View,
        };
        for scope in [
            view,
            Open {
                mode: Mode::Edit,
                ..view
            },
        ] {
            let mut bytes = scope.encode().unwrap();
            assert_eq!(Open::decode(&bytes), Ok(scope));
            assert_eq!(Open::decode(&bytes[..53]), Err(InvalidScope));
            assert_eq!(
                Open::decode(&[bytes.as_slice(), &[0]].concat()),
                Err(InvalidScope)
            );
            bytes[53] = 3;
            assert_eq!(Open::decode(&bytes), Err(InvalidScope));
        }
        for start in [5, 21, 37] {
            let mut bytes = view.encode().unwrap();
            bytes[start..start + 16].fill(0);
            assert_eq!(Open::decode(&bytes), Err(InvalidScope));
        }
        let mut bytes = view.encode().unwrap();
        bytes[4] = 2;
        assert_eq!(Open::decode(&bytes), Err(InvalidScope));
    }
}
