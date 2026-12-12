//! The dedicated hardware prompt for one approved folder metadata batch.

use crate::{ProfileId, ResourceId, VaultId, document, folder::MAX_FILES, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 114;
pub(super) const NAVIGATION_OFFER: u8 = 214;
pub(super) const APP_ACCESS_OFFER: u8 = 236;
pub(super) const NAVIGATION_APP_ACCESS_OFFER: u8 = 243;
/// Access ends with the monitored local Windows sign-in or key connection.
pub const ACCESS_UNTIL_LOCK: u32 = u32::MAX;
const MAX_APPLICATIONS_BYTES: usize = 4096;
const MAX_APPLICATION_ROW_BYTES: usize = MAX_LABEL_BYTES + " (view and edit)".len();
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 32
    + 8
    + 32
    + 2
    + 8
    + MAX_LABEL_BYTES
    + MAX_APPLICATIONS_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES
    + MAX_FILES * (18 + MAX_LABEL_BYTES);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File<'a> {
    pub resource: ResourceId,
    pub name: &'a str,
}

pub struct Offer<'a> {
    pub binding: Binding,
    pub vault: VaultId,
    pub profile: ProfileId,
    pub user_label: &'a str,
    pub application_label: &'a str,
    pub files: Vec<File<'a>>,
    pub navigation_only: bool,
    pub app_access: bool,
    pub verify_for_ms: u32,
    pub access_for_ms: u32,
    pub rp_id: &'a str,
    pub credential: &'a [u8],
    pub prf_input: [u8; 32],
}

pub fn encode_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    check_scope(offer)?;
    validate_application_label(offer.application_label, offer.app_access)?;
    let fields = [
        check_text(offer.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        offer.application_label.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
    let mut used = write_frame(
        offer.binding,
        match (offer.navigation_only, offer.app_access) {
            (true, true) => NAVIGATION_APP_ACCESS_OFFER,
            (true, false) => NAVIGATION_OFFER,
            (false, true) => APP_ACCESS_OFFER,
            (false, false) => OFFER,
        },
        &[
            &offer.vault.0,
            &offer.profile.0,
            &offer.verify_for_ms.to_le_bytes(),
            &offer.access_for_ms.to_le_bytes(),
            &offer.prf_input,
            &(offer.files.len() as u16).to_le_bytes(),
            &sizes[0],
            fields[0],
            &sizes[1],
            fields[1],
            &sizes[2],
            fields[2],
            &sizes[3],
            fields[3],
        ],
        output,
    )?;
    for file in &offer.files {
        let end = used + 18 + file.name.len();
        let row = output.get_mut(used..end).ok_or(Error::InvalidLength)?;
        row[..16].copy_from_slice(&file.resource.0);
        row[16..18].copy_from_slice(&(file.name.len() as u16).to_le_bytes());
        row[18..].copy_from_slice(file.name.as_bytes());
        used = end;
    }
    Ok(used)
}

pub fn decode_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_OFFER_BYTES)?;
    if !matches!(
        tag,
        OFFER | NAVIGATION_OFFER | APP_ACCESS_OFFER | NAVIGATION_APP_ACCESS_OFFER
    ) {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let vault = VaultId(*take(&mut rest)?);
    let profile = ProfileId(*take(&mut rest)?);
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let access_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let count = usize::from(u16::from_le_bytes(*take(&mut rest)?));
    if !(1..=MAX_FILES).contains(&count) {
        return Err(Error::InvalidScope);
    }
    let user_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let app_access = matches!(tag, APP_ACCESS_OFFER | NAVIGATION_APP_ACCESS_OFFER);
    let application_label = std::str::from_utf8(field(&mut rest, 1, MAX_APPLICATIONS_BYTES)?)
        .map_err(|_| Error::InvalidField)?;
    validate_application_label(application_label, app_access)?;
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        files.push(File {
            resource: ResourceId(*take(&mut rest)?),
            name: text(&mut rest, MAX_LABEL_BYTES)?,
        });
    }
    require_end(rest)?;
    let offer = Offer {
        binding,
        vault,
        profile,
        user_label,
        application_label,
        files,
        navigation_only: matches!(tag, NAVIGATION_OFFER | NAVIGATION_APP_ACCESS_OFFER),
        app_access,
        verify_for_ms,
        access_for_ms,
        rp_id,
        credential,
        prf_input,
    };
    check_scope(&offer)?;
    Ok(offer)
}

/// Folder app approvals may carry display rows separated by line feeds.
pub fn validate_application_label(label: &str, app_access: bool) -> Result<(), Error> {
    if !app_access || !label.contains('\n') {
        let limit = if app_access {
            MAX_APPLICATION_ROW_BYTES
        } else {
            MAX_LABEL_BYTES
        };
        return check_text(label.as_bytes(), limit).map(|_| ());
    }
    check_field(label.as_bytes(), 1, MAX_APPLICATIONS_BYTES)?;
    for row in label.split('\n') {
        check_text(row.as_bytes(), MAX_APPLICATION_ROW_BYTES)?;
    }
    Ok(())
}

fn text<'a>(input: &mut &'a [u8], maximum: usize) -> Result<&'a str, Error> {
    check_text(field(input, 1, maximum)?, maximum)
}

fn check_scope(offer: &Offer<'_>) -> Result<(), Error> {
    if [offer.vault.0, offer.profile.0].contains(&[0; 16])
        || offer.verify_for_ms == 0
        || offer.access_for_ms < offer.verify_for_ms
        || !(1..=MAX_FILES).contains(&offer.files.len())
        || (offer.navigation_only && offer.files.len() != 1)
        || offer.files[0].resource.0 == [0; 16]
        || !offer
            .files
            .windows(2)
            .all(|pair| pair[0].resource < pair[1].resource)
    {
        return Err(Error::InvalidScope);
    }
    for file in &offer.files {
        check_text(file.name.as_bytes(), MAX_LABEL_BYTES)?;
        document::require_component(file.name).map_err(|_| Error::InvalidField)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RequestId, SessionId,
        prompt::{self, InitialOffer},
    };

    #[test]
    fn folder_offer_binds_the_full_batch_and_rejects_bad_labels_and_ids() {
        let name = "a".repeat(MAX_LABEL_BYTES);
        let rp = "b".repeat(MAX_RP_BYTES);
        let binding = Binding {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            challenge: [3; 32],
        };
        let mut offer = Offer {
            binding,
            vault: VaultId([4; 16]),
            profile: ProfileId([5; 16]),
            user_label: &name,
            application_label: &name,
            navigation_only: false,
            app_access: false,
            files: (1..=MAX_FILES)
                .map(|index| {
                    let mut id = [0; 16];
                    id[..2].copy_from_slice(&(index as u16).to_be_bytes());
                    File {
                        resource: ResourceId(id),
                        name: &name,
                    }
                })
                .collect(),
            verify_for_ms: 10,
            access_for_ms: 20,
            rp_id: &rp,
            credential: &[6; MAX_CREDENTIAL_BYTES],
            prf_input: [7; 32],
        };
        let mut frame = vec![0; MAX_OFFER_BYTES + 1];
        let used = encode_offer(&offer, &mut frame).unwrap();
        assert_eq!(
            used,
            MAX_OFFER_BYTES - MAX_APPLICATIONS_BYTES + MAX_LABEL_BYTES
        );
        let Ok(InitialOffer::Folder(decoded)) = prompt::decode_initial_offer(&frame[..used]) else {
            panic!("expected a folder offer")
        };
        assert_eq!(decoded.binding, binding);
        assert_eq!(decoded.files, offer.files);
        assert!(!decoded.app_access);
        offer.app_access = true;
        let mut applications = format!("{}\n", "a".repeat(255)).repeat(15);
        applications.push_str(&"b".repeat(256));
        offer.application_label = &applications;
        let used = encode_offer(&offer, &mut frame).unwrap();
        assert_eq!(used, MAX_OFFER_BYTES);
        let Ok(InitialOffer::Folder(decoded)) = prompt::decode_initial_offer(&frame[..used]) else {
            panic!("expected an app-enabled folder offer")
        };
        assert!(decoded.app_access);
        assert_eq!(decoded.application_label, applications);
        let oversized = format!("{applications}b");
        offer.application_label = &oversized;
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidLength));
        offer.application_label = "App One\n\nApp Two";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidLength));
        offer.application_label = "App One\nApp \u{202e}Two";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.app_access = false;
        offer.application_label = "App One\nApp Two";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.application_label = &name;
        assert!(prompt::decode_offer(&frame[..used]).is_err());
        assert!(decode_offer(&frame[..used - 1]).is_err());
        assert!(decode_offer(&frame[..used + 1]).is_err());
        offer.files[0].name = "Quarter\u{202e}report";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.files[0] = offer.files[1];
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.files.truncate(1);
        offer.navigation_only = true;
        let used = encode_offer(&offer, &mut frame).unwrap();
        let decoded = decode_offer(&frame[..used]).unwrap();
        assert_eq!(decoded.files, offer.files);
        assert!(decoded.navigation_only);
        assert!(!decoded.app_access);
        offer.app_access = true;
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::Folder(decoded)) = prompt::decode_initial_offer(&frame[..used]) else {
            panic!("expected an app-enabled navigation offer")
        };
        assert_eq!(decoded.files, offer.files);
        assert!(decoded.navigation_only && decoded.app_access);
        offer.files.clear();
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }
}
