include!("../../packaging/windows/version_resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/version_resource.rs");
    embed_version_resources(&[("vault-sqlite-connector", "Mexasafe SQLite connector")]);
}
