//! Embed the signed release payload named by `MEXASAFE_SETUP_PAYLOAD` (ADR 0800).
//! Without it the binary carries no payload and `install` refuses to run.
use std::{env, fs, path::PathBuf};

fn main() {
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
    fs::write(out.join("payload.rs"), source).expect("write payload.rs");
}
