// Shared by crate build scripts through `include!`. Writes a Win32 VERSIONINFO
// resource file (.res) for each named binary and links it into that binary.
// Code signing requires the same product name and version on every signed file.
// ponytail: writes the .res bytes directly so builds need neither rc.exe nor a
// resource-compiler crate. Covers VERSIONINFO only; add icons through a real
// .rc file when a binary needs one.

fn embed_version_resources(binaries: &[(&str, &str)]) {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").expect("Cargo package version");
    let out_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    for (binary, description) in binaries {
        let path = out_dir.join(format!("{binary}.version.res"));
        std::fs::write(&path, version_resource(binary, description, &version))
            .expect("write the version resource");
        println!("cargo:rustc-link-arg-bin={binary}={}", path.display());
    }
}

fn version_resource(binary: &str, description: &str, version: &str) -> Vec<u8> {
    let parts: Vec<u16> = version
        .split(['.', '-', '+'])
        .take(3)
        .map(|part| part.parse().expect("numeric package version"))
        .collect();
    let (major, minor, patch) = (parts[0] as u32, parts[1] as u32, parts[2] as u32);
    let file_name = format!("{binary}.exe");
    let copyright = "Copyright (c) 2026 Mexasafe contributors. MIT OR Apache-2.0.";
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "Mexasafe contributors"),
        ("FileDescription", description),
        ("FileVersion", version),
        ("InternalName", binary),
        ("LegalCopyright", copyright),
        ("OriginalFilename", file_name.as_str()),
        ("ProductName", "Mexasafe"),
        ("ProductVersion", version),
    ]
    .iter()
    .map(|(key, value)| {
        let text = utf16z(value);
        version_node(key, 1, (text.len() / 2) as u16, &text, &[])
    })
    .collect();
    let table = version_node("040904B0", 1, 0, &[], &strings);
    let string_info = version_node("StringFileInfo", 1, 0, &[], &[table]);
    let translation = [0x09u8, 0x04, 0xB0, 0x04];
    let var = version_node("Translation", 0, 4, &translation, &[]);
    let var_info = version_node("VarFileInfo", 1, 0, &[], &[var]);

    let mut fixed = Vec::with_capacity(52);
    for value in [
        0xFEEF_04BDu32,
        0x0001_0000,
        (major << 16) | minor,
        patch << 16,
        (major << 16) | minor,
        patch << 16,
        0x3F,
        0,
        0x0004_0004, // VOS_NT_WINDOWS32
        1,           // VFT_APP
        0,
        0,
        0,
    ] {
        fixed.extend_from_slice(&value.to_le_bytes());
    }
    let info = version_node("VS_VERSION_INFO", 0, 52, &fixed, &[string_info, var_info]);

    // An empty resource entry starts every .res file.
    let mut res = resource_entry(0, 0, &[]);
    res.extend(resource_entry(16, 1, &info)); // RT_VERSION, ID 1
    res
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn pad4(bytes: &mut Vec<u8>) {
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
}

fn version_node(key: &str, kind: u16, value_length: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut node = vec![0, 0];
    node.extend_from_slice(&value_length.to_le_bytes());
    node.extend_from_slice(&kind.to_le_bytes());
    node.extend(utf16z(key));
    pad4(&mut node);
    node.extend_from_slice(value);
    for child in children {
        pad4(&mut node);
        node.extend_from_slice(child);
    }
    let length = u16::try_from(node.len()).expect("version resource size");
    node[..2].copy_from_slice(&length.to_le_bytes());
    node
}

fn resource_entry(kind: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(32 + data.len() + 3);
    entry.extend_from_slice(&(data.len() as u32).to_le_bytes());
    entry.extend_from_slice(&32u32.to_le_bytes());
    for word in [0xFFFFu16, kind, 0xFFFF, id] {
        entry.extend_from_slice(&word.to_le_bytes());
    }
    entry.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    let (flags, language) = if data.is_empty() { (0u16, 0u16) } else { (0x0030, 0x0409) };
    entry.extend_from_slice(&flags.to_le_bytes());
    entry.extend_from_slice(&language.to_le_bytes());
    entry.extend_from_slice(&0u32.to_le_bytes()); // Version
    entry.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    entry.extend_from_slice(data);
    pad4(&mut entry);
    entry
}
