//! Embed the signed release payload named by `MEXASAFE_SETUP_PAYLOAD` (ADR 0800).
//! Without it the binary carries no payload and `install` refuses to run.
//! A test build also embeds its test signer certificate
//! (`MEXASAFE_SETUP_TEST_SIGNER`, a DER `.cer`) and every build may embed the
//! upstream WinFsp installer (`MEXASAFE_SETUP_WINFSP`, an `.msi`), ADR 0819.
use std::{env, fs, path::PathBuf};

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let source = "../../packaging/windows/CommonControls.manifest";
        let out_dir = std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR");
        let manifest = std::path::PathBuf::from(out_dir).join("CommonControls.manifest");
        std::fs::copy(source, &manifest).expect("copy the Common Controls manifest");
        println!("cargo:rerun-if-changed={source}");
        // Setup runs elevated from the download folder. Load its imported DLLs
        // from System32 only. `main` does the same for libraries loaded later.
        println!("cargo:rustc-link-arg-bin=mexasafe-setup=/DEPENDENTLOADFLAG:0x800");
        println!("cargo:rustc-link-arg-bin=mexasafe-setup=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=mexasafe-setup=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }

    println!("cargo:rerun-if-env-changed=MEXASAFE_SETUP_PAYLOAD");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let mut source = String::from("pub static PAYLOAD: &[(&str, &[u8])] = &[\n");
    if let Some(dir) = env::var_os("MEXASAFE_SETUP_PAYLOAD") {
        let dir = PathBuf::from(dir);
        println!("cargo:rerun-if-changed={}", dir.display());
        let mut names: Vec<String> = fs::read_dir(&dir)
            .expect("read MEXASAFE_SETUP_PAYLOAD")
            .map(|entry| {
                let entry = entry.expect("payload entry");
                assert!(
                    entry.file_type().expect("payload entry type").is_file(),
                    "payload entries must be files"
                );
                entry
                    .file_name()
                    .into_string()
                    .expect("payload names are UTF-8")
            })
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            println!("cargo:rerun-if-changed={}", path.display());
            source.push_str(&format!(
                "    ({name:?}, include_bytes!({:?})),\n",
                path.display().to_string()
            ));
        }
    }
    source.push_str("];\n");
    for (variable, name) in [
        ("MEXASAFE_SETUP_TEST_SIGNER", "TEST_SIGNER"),
        ("MEXASAFE_SETUP_WINFSP", "WINFSP_MSI"),
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
        match env::var_os(variable) {
            Some(path) => {
                let path = PathBuf::from(path);
                assert!(path.is_file(), "{variable} must name a file");
                println!("cargo:rerun-if-changed={}", path.display());
                source.push_str(&format!(
                    "pub static {name}: Option<&[u8]> = Some(include_bytes!({:?}));\n",
                    path.display().to_string()
                ));
            }
            None => source.push_str(&format!("pub static {name}: Option<&[u8]> = None;\n")),
        }
    }
    fs::write(out.join("payload.rs"), source).expect("write payload.rs");
}
