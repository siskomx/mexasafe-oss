//! What the single installer brings with it (ADR 0819): trust for its own
//! test signer, only when the operator's --signer-sha256 names it, and the
//! unmodified upstream WinFsp installer.
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::{
    install, payload,
    win::{self, Result},
};

/// SHA-256 of the Navimatics LLC leaf certificate that signs WinFsp 2.2; the
/// service pins the same publisher for the WinFsp runtime it loads.
const WINFSP_PUBLISHER: [u8; 32] = [
    0x2d, 0x64, 0x34, 0x83, 0x63, 0x3d, 0xc5, 0x19, 0x67, 0xb4, 0x04, 0x6e, 0x0a, 0x9f, 0xc3, 0xf7,
    0xfb, 0xf2, 0xd7, 0xd5, 0xa0, 0x90, 0x80, 0x26, 0x9a, 0x3d, 0xf6, 0x17, 0x3b, 0x36, 0xf7, 0x1f,
];

/// The embedded test signer's SHA-256, if this is a test build.
pub fn test_signer() -> Option<[u8; 32]> {
    payload::TEST_SIGNER.map(|der| Sha256::digest(der).into())
}

/// Check that the embedded test signer is the one the operator pinned.
fn pinned(der: Option<&'static [u8]>, pin: Option<[u8; 32]>) -> Result<Option<&'static [u8]>> {
    let Some(der) = der else {
        return Ok(None);
    };
    let digest: [u8; 32] = Sha256::digest(der).into();
    match pin {
        None => Err("This test-signed installer trusts its own certificate only when --signer-sha256 names it. Copy SignerSha256 from the release page.".into()),
        Some(pin) if pin != digest => Err(
            "The embedded test signer does not match --signer-sha256. Use the SignerSha256 from the release page."
                .into(),
        ),
        Some(_) => Ok(Some(der)),
    }
}

#[test]
fn the_test_signer_is_trusted_only_under_its_own_pin() {
    static CERT: &[u8] = b"synthetic certificate";
    let digest: [u8; 32] = Sha256::digest(CERT).into();
    assert_eq!(pinned(None, None), Ok(None));
    assert_eq!(pinned(None, Some([1; 32])), Ok(None));
    assert!(pinned(Some(CERT), None).is_err());
    assert!(pinned(Some(CERT), Some([1; 32])).is_err());
    assert_eq!(pinned(Some(CERT), Some(digest)), Ok(Some(CERT)));
}

/// Every test signer that setup trusted on this PC, so that uninstall and a
/// signer change can end that trust. Only administrators can write it.
const SIGNERS_KEY: &str = "SOFTWARE\\MexasafeTestSigners";

/// Trust the pinned test signer on this PC so Windows accepts this release.
/// True when it was not trusted before.
pub fn trust_test_signer(pin: Option<[u8; 32]>) -> Result<bool> {
    let Some(der) = pinned(payload::TEST_SIGNER, pin)? else {
        return Ok(false);
    };
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    // Record it first: a trusted signer without a record would stay.
    let name = crate::manifest::hex(&<[u8; 32]>::from(Sha256::digest(der)));
    drop(win::create_key(
        SIGNERS_KEY,
        Some(crate::setup::UNFINISHED_DACL),
    )?);
    let (key, _) = win::create_key(&format!("{SIGNERS_KEY}\\{name}"), None)?;
    key.set_binary("Certificate", der)?;
    key.flush();
    let added = win::add_machine_root(der)?;
    if added {
        println!("This PC now trusts the Mexasafe test signer.");
    }
    Ok(added)
}

/// Stop trusting the test signers of this and earlier releases, except this
/// build's own while it stays installed.
pub fn forget_test_signers(keep_own: bool) -> Result<()> {
    let own = payload::TEST_SIGNER;
    let mut signers: Vec<Vec<u8>> = Vec::new();
    if let Some(key) = win::open_key(SIGNERS_KEY, false)? {
        for name in key.subkeys()? {
            let path = format!("{SIGNERS_KEY}\\{name}");
            if let Some(signer) = win::open_key(&path, false)?
                && let Some((_, der)) = signer.get("Certificate")?
            {
                signers.push(der);
            }
        }
    }
    signers.extend(own.map(<[u8]>::to_vec));
    for der in signers {
        if keep_own && own == Some(&der[..]) {
            continue;
        }
        if win::remove_machine_root(&der)? {
            println!("This PC no longer trusts a Mexasafe test signer.");
        }
        let name = crate::manifest::hex(&<[u8; 32]>::from(Sha256::digest(&der)));
        win::delete_tree(&format!("{SIGNERS_KEY}\\{name}"))?;
    }
    if !keep_own {
        win::delete_tree(SIGNERS_KEY)?;
    }
    Ok(())
}

/// Return the WinFsp driver service, installing the embedded WinFsp first when it is missing.
pub fn ensure_winfsp() -> Result<String> {
    if let Ok(driver) = install::winfsp_driver_service() {
        return Ok(driver);
    }
    let Some(msi) = payload::WINFSP_MSI else {
        return install::winfsp_driver_service()
            .map_err(|e| format!("{e} Install WinFsp 2.x from https://winfsp.dev first."));
    };
    let root = win::system_windows_directory()?;
    let directory = format!("{root}\\Temp\\Mexasafe-WinFsp-{}", win::new_guid()?);
    win::create_directory(&directory, install::PRIVATE_DACL)?;
    let installed = install_winfsp(&directory, msi);
    let _ = std::fs::remove_dir_all(&directory);
    installed?;
    install::winfsp_driver_service()
        .map_err(|e| format!("{e} WinFsp was installed; restart Windows and run setup again."))
}

fn install_winfsp(directory: &str, msi: &[u8]) -> Result<()> {
    let file = format!("{directory}\\winfsp.msi");
    win::write_new_file(&file, msi, None)?;
    if win::authenticode_signer(Path::new(&file))? != WINFSP_PUBLISHER {
        return Err("The embedded WinFsp installer is not signed by the WinFsp publisher.".into());
    }
    println!("Installing WinFsp...");
    match win::system_tool("msiexec.exe", &["/i", &file, "/qn", "/norestart"])? {
        0 | 3010 => Ok(()),
        code => Err(format!("The WinFsp installer exited {code}.")),
    }
}
