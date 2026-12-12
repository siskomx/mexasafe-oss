include!("../../packaging/windows/version_resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/version_resource.rs");
    embed_version_resources(&[
        ("vault-service", "Mexasafe service"),
        ("vault-approval", "Mexasafe approval"),
        ("vault-profile-runtime", "Mexasafe profile runtime"),
    ]);
    println!("cargo:rustc-check-cfg=cfg(mexasafe_native_workspace)");
    let native_workspace = matches!(
        std::env::var("TARGET").as_deref(),
        Ok("x86_64-pc-windows-msvc" | "aarch64-pc-windows-msvc")
    );
    if native_workspace {
        println!("cargo:rustc-cfg=mexasafe_native_workspace");
    }
    #[cfg(feature = "winfsp-pilot")]
    if native_workspace {
        let source = "../../native/windows-workspace/winfsp_vault_pilot.c";
        let sdk = std::env::var_os("MEXASAFE_WINFSP_SDK")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files (x86)\WinFsp"));
        println!("cargo:rerun-if-changed={source}");
        println!("cargo:rerun-if-changed=../../native/windows-workspace/workspace_callback.h");
        println!("cargo:rerun-if-env-changed=MEXASAFE_WINFSP_SDK");
        cc::Build::new()
            .file(source)
            .include(sdk.join("inc"))
            .compile("mexasafe-winfsp-pilot");
    }
    #[cfg(feature = "dokany-pilot")]
    if native_workspace {
        let source = "../../native/windows-workspace/dokany_vault_pilot.c";
        let sdk = std::env::var_os("MEXASAFE_DOKANY_SDK")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(r"C:\Program Files\Dokan\DokanLibrary-2.3.1")
            });
        println!("cargo:rerun-if-changed={source}");
        println!("cargo:rerun-if-changed=../../native/windows-workspace/workspace_callback.h");
        println!("cargo:rerun-if-env-changed=MEXASAFE_DOKANY_SDK");
        cc::Build::new()
            .file(source)
            .include(sdk.join("include"))
            .compile("mexasafe-dokany-pilot");
        println!("cargo:rustc-link-lib=advapi32");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let source = "../../packaging/windows/CommonControls.manifest";
        let out_dir = std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR");
        let manifest = std::path::PathBuf::from(out_dir).join("CommonControls.manifest");
        std::fs::copy(source, &manifest).expect("copy the Common Controls manifest");
        println!("cargo:rerun-if-changed={source}");
        println!("cargo:rustc-link-arg-bin=vault-approval=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=vault-approval=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
