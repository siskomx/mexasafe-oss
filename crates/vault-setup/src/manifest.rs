//! The signed release manifest (`ReleaseManifest.psd1`) as written by
//! `packaging/windows/New-ReleaseManifest.ps1`, and the payload inventory.

/// Release format 7 (ADR 0800): no PowerShell in the payload.
pub const FORMAT: u32 = 7;
pub const MANIFEST: &str = "ReleaseManifest.psd1";
pub const MAX_MANIFEST: usize = 65_536;

pub const PAYLOAD_NAMES: [&str; 7] = [
    "vault-service.exe",
    "vault-approval.exe",
    "vault-cli.exe",
    "vault-desktop.exe",
    "vault-sqlite-connector.exe",
    "MexasafeExplorer.dll",
    "vault-profile-runtime.exe",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub architecture: String,
    /// Payload file names with their SHA-256, in manifest order.
    pub files: Vec<(String, [u8; 32])>,
}

impl Manifest {
    pub fn digest(&self, name: &str) -> Option<[u8; 32]> {
        self.files
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, digest)| *digest)
    }
}

pub fn is_version(text: &str) -> bool {
    let parts: Vec<_> = text.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 9
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == &"0" || !part.starts_with('0'))
        })
}

pub fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in bytes.chunks(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = (high * 16 + low) as u8;
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Parse the exact manifest layout. The Authenticode block that follows the
/// data is ignored here; the caller verifies the signature separately.
pub fn parse(bytes: &[u8]) -> Result<Manifest, &'static str> {
    if bytes.len() > MAX_MANIFEST {
        return Err("The release manifest is too large.");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "The release manifest is not ASCII.")?;
    if !text.is_ascii() {
        return Err("The release manifest is not ASCII.");
    }
    let data = text
        .split("# SIG # Begin signature block")
        .next()
        .unwrap_or_default();
    let lines: Vec<&str> = data.split("\r\n").collect();
    let invalid = "The signed release manifest is not in the expected format.";
    let take = |line: Option<&&str>, prefix: &str, suffix: &str| -> Result<String, &'static str> {
        let line = line.ok_or(invalid)?;
        line.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .map(str::to_owned)
            .ok_or(invalid)
    };
    if lines.first() != Some(&"@{") {
        return Err(invalid);
    }
    let format = take(lines.get(1), "    Format = ", "")?;
    if format != FORMAT.to_string() {
        return Err("This installer requires release format 7.");
    }
    let version = take(lines.get(2), "    Version = '", "'")?;
    let architecture = take(lines.get(3), "    Architecture = '", "'")?;
    if !is_version(&version) || !matches!(architecture.as_str(), "x64" | "ARM64") {
        return Err(invalid);
    }
    if lines.get(4) != Some(&"    Files = @{") {
        return Err(invalid);
    }
    let mut files = Vec::new();
    let mut index = 5;
    while let Some(line) = lines.get(index) {
        if *line == "    }" {
            break;
        }
        let entry = line.strip_prefix("        '").ok_or(invalid)?;
        let (name, rest) = entry.split_once("' = '").ok_or(invalid)?;
        let digest = rest.strip_suffix('\'').ok_or(invalid)?;
        if digest.bytes().any(|b| b.is_ascii_lowercase()) {
            return Err(invalid);
        }
        let digest = parse_hex32(digest).ok_or(invalid)?;
        if files
            .iter()
            .any(|(existing, _): &(String, _)| existing == name)
        {
            return Err(invalid);
        }
        files.push((name.to_owned(), digest));
        index += 1;
    }
    if lines.get(index) != Some(&"    }") || lines.get(index + 1) != Some(&"}") {
        return Err(invalid);
    }
    if lines[index + 2..].iter().any(|line| !line.is_empty()) {
        return Err(invalid);
    }
    if files.len() != PAYLOAD_NAMES.len()
        || PAYLOAD_NAMES
            .iter()
            .any(|name| !files.iter().any(|(file, _)| file == name))
    {
        return Err("The signed release payload inventory is incomplete.");
    }
    Ok(Manifest {
        version,
        architecture,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        let mut lines = vec![
            "@{".to_owned(),
            "    Format = 7".to_owned(),
            "    Version = '1.2.3'".to_owned(),
            "    Architecture = 'x64'".to_owned(),
            "    Files = @{".to_owned(),
        ];
        for (index, name) in PAYLOAD_NAMES.iter().enumerate() {
            lines.push(format!(
                "        '{name}' = '{}'",
                format!("{index:X}").repeat(64)
            ));
        }
        lines.extend(["    }".to_owned(), "}".to_owned(), String::new()]);
        lines.join("\r\n")
    }

    #[test]
    fn parses_the_written_layout_and_ignores_the_signature_block() {
        let text = sample() + "# SIG # Begin signature block\r\n# abc\r\n";
        let manifest = parse(text.as_bytes()).unwrap();
        assert_eq!(manifest.version, "1.2.3");
        assert_eq!(manifest.architecture, "x64");
        assert_eq!(manifest.digest("vault-cli.exe"), Some([0x22; 32]));
    }

    #[test]
    fn rejects_other_formats_extra_files_and_bad_digests() {
        assert!(parse(sample().replace("Format = 7", "Format = 6").as_bytes()).is_err());
        assert!(
            parse(
                sample()
                    .replace("'vault-cli.exe'", "'Write-BrokerPolicy.ps1'")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            parse(
                sample()
                    .replace(&"1".repeat(64), &"g".repeat(64))
                    .as_bytes()
            )
            .is_err()
        );
        assert!(parse(sample().replace("'1.2.3'", "'01.2.3'").as_bytes()).is_err());
        assert!(parse((sample() + "extra\r\n").as_bytes()).is_err());
    }

    #[test]
    fn versions_and_hex_are_strict() {
        assert!(is_version("0.10.2") && !is_version("1.2") && !is_version("1.02.3"));
        assert_eq!(parse_hex32(&"aB".repeat(32)), Some([0xab; 32]));
        assert_eq!(hex(&[0x0f, 0xa0]), "0FA0");
    }
}
