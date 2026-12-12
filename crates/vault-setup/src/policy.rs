//! Installer checks on the approved broker policy, ported from
//! `ReleasePayload.psm1` (Assert-InstallPolicyImages and Test-MexasafePolicyUses*).

pub const MAX_POLICY: usize = 262_144;
const HEADER: &str = "MexasafeBrokerPolicy\t1";

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| b.is_ascii_hexdigit())
}

pub struct Policy<'a> {
    lines: Vec<&'a str>,
}

impl<'a> Policy<'a> {
    pub fn parse(record: &'a [u8]) -> Result<Self, &'static str> {
        if record.is_empty() || record.len() > MAX_POLICY {
            return Err("The broker policy must be at most 256 KiB.");
        }
        let text = std::str::from_utf8(record)
            .map_err(|_| "The broker policy must be UTF-8 without a byte order mark.")?;
        let lines = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect();
        Ok(Self { lines })
    }

    fn is_broker(&self) -> bool {
        self.lines.first() == Some(&HEADER) && self.lines.len() > 1
    }

    pub fn rows(&self, name: &str) -> impl Iterator<Item = Vec<&'a str>> + '_ {
        let prefix = format!("{name}\t");
        self.lines
            .iter()
            .filter(move |line| line.starts_with(&prefix))
            .map(|line| line.split('\t').skip(1).collect())
    }

    /// Format 7 accepts only a vault broker policy that selects the installed
    /// approval image and omits the reference editor and legacy rows.
    pub fn check_images(&self, installed: &str) -> Result<(), &'static str> {
        if self.lines.first() == Some(&"MexasafeAuditReceiver\t1") {
            return Err("The audit receiver policy requires release payload format 4 or 5.");
        }
        if !self.is_broker() {
            return Err("The broker policy must be version 1 tab-delimited UTF-8.");
        }
        if self.rows("workspace-volume").next().is_some() {
            return Err(
                "This release requires upstream workspace providers. Remove the legacy workspace-volume entry and configure a WinFsp or Dokany slot.",
            );
        }
        let prompt = format!("{installed}\\vault-approval.exe");
        let prompts: Vec<_> = self.rows("prompt").collect();
        if prompts.len() != 1
            || prompts[0].len() != 2
            || prompts[0][0].is_empty()
            || prompts[0][1] != prompt
        {
            return Err("The broker policy must select the installed approval image.");
        }
        if self.rows("editor").next().is_some()
            || self.rows("application-digests").next().is_some()
            || self.rows("application-publishers").next().is_some()
        {
            return Err(
                "The broker policy for this release must omit the reference editor and paired image pins.",
            );
        }
        Ok(())
    }

    pub fn uses_companion(&self) -> bool {
        self.is_broker()
            && self
                .rows("document-profile-identity")
                .any(|row| row.len() == 2 && is_hex(row[0], 32) && row[1] == "companion")
    }

    pub fn uses_winfsp(&self) -> bool {
        self.is_broker()
            && ["winfsp-workspace-volume", "winfsp-local-workspace-volume"]
                .iter()
                .any(|name| {
                    self.rows(name)
                        .any(|row| row.len() == 1 && !row[0].is_empty())
                })
    }

    pub fn uses_signed_in_workspace_desktop(&self) -> bool {
        if !self.is_broker() {
            return false;
        }
        let mut contained: Vec<String> = self
            .rows("document-profile-isolation")
            .filter(|row| row.len() == 2 && is_hex(row[0], 32) && row[1] == "contained")
            .map(|row| row[0].to_ascii_lowercase())
            .collect();
        for row in self.rows("document-profile-identity") {
            if row.len() == 2 && is_hex(row[0], 32) && row[1] == "companion" {
                let id = row[0].to_ascii_lowercase();
                contained.retain(|entry| *entry != id);
            }
        }
        self.rows("document-profile").any(|row| {
            row.len() == 7
                && is_hex(row[0], 32)
                && !row[1].is_empty()
                && !row[2].is_empty()
                && is_hex(row[3], 64)
                && is_hex(row[4], 64)
                && matches!(row[5], "view" | "view-edit")
                && row[6] == "broker-named-workspace-v1"
                && contained.contains(&row[0].to_ascii_lowercase())
        })
    }

    pub fn uses_release_browser(&self, installed: &str) -> bool {
        let desktop = format!("{installed}\\vault-desktop.exe");
        self.is_broker()
            && self.rows("document-profile").any(|row| {
                row.len() >= 6
                    && is_hex(row[0], 32)
                    && !row[1].is_empty()
                    && row[2].eq_ignore_ascii_case(&desktop)
                    && match &row[3..] {
                        ["release", "release", "metadata"]
                        | ["release", "release", "metadata", "broker-ipc-v1"] => true,
                        [digest, "hash-only", "metadata", "broker-ipc-v1"] => is_hex(digest, 64),
                        _ => false,
                    }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "C:\\Program Files\\Mexasafe";

    fn policy(extra: &str) -> String {
        format!(
            "{HEADER}\nprompt\t{}\t{DIR}\\vault-approval.exe\r\nworkspace\tC:\\W\n{extra}",
            "02".repeat(16)
        )
    }

    #[test]
    fn accepts_the_installed_prompt_and_refuses_legacy_rows() {
        assert!(
            Policy::parse(policy("").as_bytes())
                .unwrap()
                .check_images(DIR)
                .is_ok()
        );
        for extra in [
            "editor\ta\tb\tc",
            "application-digests\tx",
            "workspace-volume\tX:",
            "prompt\tb\tc",
        ] {
            assert!(
                Policy::parse(policy(extra).as_bytes())
                    .unwrap()
                    .check_images(DIR)
                    .is_err(),
                "{extra}"
            );
        }
        let other = policy("").replace("Mexasafe\\vault", "Other\\vault");
        assert!(
            Policy::parse(other.as_bytes())
                .unwrap()
                .check_images(DIR)
                .is_err()
        );
        assert!(
            Policy::parse(b"MexasafeAuditReceiver\t1\n")
                .unwrap()
                .check_images(DIR)
                .is_err()
        );
        assert!(Policy::parse(b"").is_err());
    }

    #[test]
    fn detects_companion_winfsp_and_runtime_rows() {
        let id = "ab".repeat(16);
        let digest = "cd".repeat(32);
        let p = policy(&format!(
            "document-profile-identity\t{id}\tcompanion\nwinfsp-local-workspace-volume\tC:\\M\n"
        ));
        let parsed = Policy::parse(p.as_bytes()).unwrap();
        assert!(parsed.uses_companion() && parsed.uses_winfsp());
        assert!(
            !Policy::parse(policy("").as_bytes())
                .unwrap()
                .uses_companion()
        );

        let contained = policy(&format!(
            "document-profile\t{id}\tApp\tC:\\a.exe\t{digest}\t{digest}\tview\tbroker-named-workspace-v1\ndocument-profile-isolation\t{}\tcontained\n",
            id.to_uppercase()
        ));
        assert!(
            Policy::parse(contained.as_bytes())
                .unwrap()
                .uses_signed_in_workspace_desktop()
        );
        let companion = format!("{contained}document-profile-identity\t{id}\tcompanion\n");
        assert!(
            !Policy::parse(companion.as_bytes())
                .unwrap()
                .uses_signed_in_workspace_desktop()
        );

        let browser = policy(&format!(
            "document-profile\t{id}\tDesk\t{}\\VAULT-DESKTOP.EXE\trelease\trelease\tmetadata\n",
            DIR
        ));
        assert!(
            Policy::parse(browser.as_bytes())
                .unwrap()
                .uses_release_browser(DIR)
        );
        let hashed = policy(&format!(
            "document-profile\t{id}\tDesk\t{DIR}\\vault-desktop.exe\t{digest}\thash-only\tmetadata\n"
        ));
        assert!(
            !Policy::parse(hashed.as_bytes())
                .unwrap()
                .uses_release_browser(DIR)
        );
    }
}
