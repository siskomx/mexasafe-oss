//! Read a program's Authenticode signer so Add a program needs no typed hash.
//! Mirrors `vault-setup`'s `authenticode_signer`: the SHA-256 of the verified
//! leaf certificate. The service still pins and checks it at launch.

use std::{os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WINTRUST_SIGNATURE_SETTINGS, WSS_VERIFY_SPECIFIC, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrustEx,
    },
};

/// The signer of a trusted embedded signature, or `None` (unsigned, catalog-signed or untrusted).
/// Must match the service's `PinnedApplication::authenticode_signer`.
pub(super) fn embedded_signer(path: &Path) -> Option<([u8; 32], Option<String>)> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut signature = WINTRUST_SIGNATURE_SETTINGS {
        cbStruct: size_of::<WINTRUST_SIGNATURE_SETTINGS>() as u32,
        dwFlags: WSS_VERIFY_SPECIFIC,
        ..WINTRUST_SIGNATURE_SETTINGS::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
            | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            | WTD_DISABLE_MD2_MD4,
        pSignatureSettings: &mut signature,
        ..WINTRUST_DATA::default()
    };
    // SAFETY: the path, file info and settings stay live through verify and close.
    unsafe {
        let trusted = WinVerifyTrustEx(INVALID_HANDLE_VALUE as _, &mut action, &mut data);
        let signer = (trusted == 0 && signature.dwVerifiedSigIndex == 0)
            .then(|| leaf_identity(&data))
            .flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(INVALID_HANDLE_VALUE as _, &mut action, &mut data);
        signer
    }
}

/// The caller holds a successful, still-open WinTrust state.
unsafe fn leaf_identity(data: &WINTRUST_DATA) -> Option<([u8; 32], Option<String>)> {
    // SAFETY: provider, signer and certificate pointers borrow from the live state.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0).as_ref()?;
        if signer.dwError != 0 {
            return None;
        }
        let leaf = WTHelperGetProvCertFromChain((&raw const *signer).cast_mut(), 0).as_ref()?;
        let cert = leaf.pCert.as_ref()?;
        if cert.pbCertEncoded.is_null() || !(1..=65_536).contains(&cert.cbCertEncoded) {
            return None;
        }
        let der = std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
        use windows_sys::Win32::Security::Cryptography::{
            CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
        };
        let mut name = [0u16; 512];
        let count = CertGetNameStringW(
            leaf.pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        ) as usize;
        let publisher = (2..name.len())
            .contains(&count)
            .then(|| String::from_utf16(&name[..count - 1]).ok())
            .flatten()
            .filter(|name| {
                !name.trim().is_empty()
                    && !name.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                    })
            });
        Some((Sha256::digest(der).into(), publisher))
    }
}

#[cfg(test)]
#[test]
fn unsigned_files_have_no_embedded_signer() {
    let file = tempfile::NamedTempFile::new().unwrap();
    assert_eq!(embedded_signer(file.path()), None);
}
