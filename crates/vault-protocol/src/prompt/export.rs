//! Review a one-use export for a specific version and destination.

use crate::{ProfileId, ResourceId, VaultId, VersionId, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 27;
pub const MAX_DESTINATION_BYTES: usize = 1024;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 80
    + 4
    + 32
    + 12
    + 3 * MAX_LABEL_BYTES
    + MAX_DESTINATION_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub version: VersionId,
    pub profile: ProfileId,
    pub destination: [u8; 16],
    pub user_label: &'a str,
    pub application_label: &'a str,
    pub document_label: &'a str,
    pub destination_label: &'a str,
    pub verify_for_ms: u32,
}

pub struct Offer<'a> {
    pub binding: Binding,
    pub scope: Scope<'a>,
    pub rp_id: &'a str,
    pub credential: &'a [u8],
    pub prf_input: [u8; 32],
}

pub fn validate_destination_label(label: &str) -> Result<(), Error> {
    check_text(label.as_bytes(), MAX_DESTINATION_BYTES).map(|_| ())
}
pub fn encode_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    let scope = offer.scope;
    check_scope(scope)?;
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.application_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.document_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.destination_label.as_bytes(), MAX_DESTINATION_BYTES)?.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        OFFER,
        &[
            &scope.vault.0,
            &scope.resource.0,
            &scope.version.0,
            &scope.profile.0,
            &scope.destination,
            &scope.verify_for_ms.to_le_bytes(),
            &offer.prf_input,
            &sizes[0],
            fields[0],
            &sizes[1],
            fields[1],
            &sizes[2],
            fields[2],
            &sizes[3],
            fields[3],
            &sizes[4],
            fields[4],
            &sizes[5],
            fields[5],
        ],
        output,
    )
}

pub fn decode_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_OFFER_BYTES)?;
    if tag != OFFER {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let vault = VaultId(*take(&mut rest)?);
    let resource = ResourceId(*take(&mut rest)?);
    let version = VersionId(*take(&mut rest)?);
    let profile = ProfileId(*take(&mut rest)?);
    let destination = *take(&mut rest)?;
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let scope = Scope {
        vault,
        resource,
        version,
        profile,
        destination,
        verify_for_ms,
        user_label: text(&mut rest, MAX_LABEL_BYTES)?,
        application_label: text(&mut rest, MAX_LABEL_BYTES)?,
        document_label: text(&mut rest, MAX_LABEL_BYTES)?,
        destination_label: text(&mut rest, MAX_DESTINATION_BYTES)?,
    };
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    require_end(rest)?;
    check_scope(scope)?;
    Ok(Offer {
        binding,
        scope,
        rp_id,
        credential,
        prf_input,
    })
}

fn text<'a>(input: &mut &'a [u8], maximum: usize) -> Result<&'a str, Error> {
    check_text(field(input, 1, maximum)?, maximum)
}

fn check_scope(scope: Scope<'_>) -> Result<(), Error> {
    if [
        scope.vault.0,
        scope.resource.0,
        scope.version.0,
        scope.profile.0,
        scope.destination,
    ]
    .contains(&[0; 16])
        || scope.verify_for_ms == 0
    {
        return Err(Error::InvalidScope);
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
    fn export_offer_correlates_destination_and_rejects_unsafe_labels() {
        let mut offer = Offer {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            scope: Scope {
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
                version: VersionId([6; 16]),
                profile: ProfileId([7; 16]),
                destination: [8; 16],
                verify_for_ms: 1000,
                user_label: "Owner",
                application_label: "Mexasafe",
                document_label: "file.opaque",
                destination_label: r"C:\Synthetic Workspace\file.opaque",
            },
            rp_id: "vault.example.invalid",
            credential: &[9; 16],
            prf_input: [10; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::Export(parsed)) = prompt::decode_initial_offer(&frame[..used]) else {
            panic!("expected export offer");
        };
        assert_eq!(parsed.binding, offer.binding);
        assert!(parsed.scope == offer.scope);
        assert!(prompt::decode_offer(&frame[..used]).is_err());
        assert!(decode_offer(&frame[..used - 1]).is_err());
        assert!(decode_offer(&frame[..used + 1]).is_err());
        offer.scope.destination_label = "unsafe\nlabel";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.scope.destination_label = "unsafe\u{202e}label";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.scope.destination = [0; 16];
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }
}
