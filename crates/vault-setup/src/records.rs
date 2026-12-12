//! Protected registry records with the format 6 layout (ADR 0800 keeps it).
use crate::manifest::Manifest;

/// `BrokerIdentity` (Write-DiscoveryMetadata.ps1).
pub fn broker_identity(service_image: &str, service_sid: &str) -> Vec<u8> {
    let image = service_image.as_bytes();
    let mut record = b"MXINST\0\x01".to_vec();
    record.extend_from_slice(&(image.len() as u32).to_le_bytes());
    record.extend_from_slice(image);
    record.extend_from_slice(service_sid.as_bytes());
    record
}

fn digest(manifest: &Manifest, name: &str) -> Result<[u8; 32], &'static str> {
    manifest
        .digest(name)
        .filter(|digest| *digest != [0; 32])
        .ok_or("The verified manifest has an invalid digest.")
}

pub struct Digests {
    pub application: Vec<u8>,
    pub clients: Vec<u8>,
    pub service: [u8; 32],
    pub profile_runtime: [u8; 32],
}

/// The digest records Set-ReleaseApplicationDigests writes for format >= 6.
pub fn digests(manifest: &Manifest) -> Result<Digests, &'static str> {
    let mut application = vec![0u8; 72];
    application[..8].copy_from_slice(b"MXAPP\x02\0\0");
    application[40..].copy_from_slice(&digest(manifest, "vault-approval.exe")?);
    let mut clients = vec![0u8; 72];
    clients[..8].copy_from_slice(b"MXCL\x01\0\0\0");
    clients[8..40].copy_from_slice(&digest(manifest, "vault-desktop.exe")?);
    clients[40..].copy_from_slice(&digest(manifest, "vault-sqlite-connector.exe")?);
    Ok(Digests {
        application,
        clients,
        service: digest(manifest, "vault-service.exe")?,
        profile_runtime: digest(manifest, "vault-profile-runtime.exe")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_matches_the_discovery_layout() {
        let record = broker_identity("C:\\P\\s.exe", "S-1-5-21-1-2-3-1001");
        assert_eq!(&record[..8], b"MXINST\0\x01");
        assert_eq!(u32::from_le_bytes(record[8..12].try_into().unwrap()), 10);
        assert_eq!(&record[12..22], b"C:\\P\\s.exe");
        assert_eq!(&record[22..], b"S-1-5-21-1-2-3-1001");
    }

    #[test]
    fn digests_follow_the_slot_layout() {
        let files = crate::manifest::PAYLOAD_NAMES
            .iter()
            .enumerate()
            .map(|(index, name)| ((*name).to_owned(), [index as u8 + 1; 32]))
            .collect();
        let manifest = Manifest {
            version: "1.0.0".into(),
            architecture: "x64".into(),
            files,
        };
        let records = digests(&manifest).unwrap();
        assert_eq!(&records.application[..8], b"MXAPP\x02\0\0");
        assert_eq!(records.application[8..40], [0; 32]);
        assert_eq!(records.application[40..], [2; 32]);
        assert_eq!(records.clients[8..40], [4; 32]);
        assert_eq!(records.clients[40..], [5; 32]);
        assert_eq!(records.service, [1; 32]);
        assert_eq!(records.profile_runtime, [7; 32]);
    }
}
