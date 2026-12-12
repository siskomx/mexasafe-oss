include!("../../packaging/windows/version_resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/version_resource.rs");
    embed_version_resources(&[
        ("vault-cli", "Mexasafe command-line tool"),
        ("vault-desktop", "Mexasafe desktop"),
    ]);
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let source = "../../packaging/windows/CommonControls.manifest";
        let out_dir = std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR");
        let manifest = std::path::PathBuf::from(out_dir).join("CommonControls.manifest");
        std::fs::copy(source, &manifest).expect("copy the Common Controls manifest");
        println!("cargo:rerun-if-changed={source}");
        println!("cargo:rustc-link-arg-bin=vault-desktop=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=vault-desktop=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
