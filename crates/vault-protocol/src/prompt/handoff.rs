//! Review access to one delivered version in a separate protected app.

use crate::{ProfileId, ResourceId, VaultId, VersionId, broker::Mode, wire};

use super::{
    Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES, Scope as DocumentScope,
    check_field, check_scope, check_text, decode_workspace_name, field, frame, take, write_frame,
};

pub(super) const OFFER: u8 = 28;
pub const MAX_OFFER_BYTES: usize = super::MAX_OFFER_BYTES + 32 + 2 + MAX_LABEL_BYTES;

#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub document: DocumentScope<'a>,
    pub source_profile: ProfileId,
    pub source_label: &'a str,
    pub version: VersionId,
}

pub struct Offer<'a> {
    pub binding: Binding,
    pub scope: Scope<'a>,
    pub rp_id: &'a str,
    pub credential: &'a [u8],
    pub prf_input: [u8; 32],
}

pub fn encode_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    let scope = offer.scope;
    validate_scope(scope)?;
    let document = scope.document;
    let mode = match document.mode {
        Mode::View => 1,
        Mode::Edit => 2,
    };
    let fields = [
        check_text(document.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.source_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(document.application_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(document.resource_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
    let workspace_name = document.workspace_name.map(str::as_bytes);
    let workspace_size = workspace_name.map(|name| (name.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        OFFER,
        &[
            &document.vault.0,
            &document.resource.0,
            &scope.version.0,
            &scope.source_profile.0,
            &document.profile.0,
            &[mode],
            &document.verify_for_ms.to_le_bytes(),
            &document.access_for_ms.to_le_bytes(),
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
            workspace_size
                .as_ref()
                .map_or(&[][..], |size| size.as_slice()),
            workspace_name.unwrap_or_default(),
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
    let source_profile = ProfileId(*take(&mut rest)?);
    let profile = ProfileId(*take(&mut rest)?);
    let mode = match *take::<1>(&mut rest)? {
        [1] => Mode::View,
        [2] => Mode::Edit,
        _ => return Err(Error::InvalidScope),
    };
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let access_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let user_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let source_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let application_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let resource_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    let scope = Scope {
        document: DocumentScope {
            vault,
            resource,
            profile,
            mode,
            user_label,
            application_label,
            resource_label,
            workspace_name: decode_workspace_name(rest)?,
            verify_for_ms,
            access_for_ms,
        },
        source_profile,
        source_label,
        version,
    };
    validate_scope(scope)?;
    Ok(Offer {
        binding,
        scope,
        rp_id,
        credential,
        prf_input,
    })
}

fn validate_scope(scope: Scope<'_>) -> Result<(), Error> {
    check_scope(scope.document)?;
    if [
        scope.document.vault.0,
        scope.document.resource.0,
        scope.document.profile.0,
        scope.version.0,
        scope.source_profile.0,
    ]
    .contains(&[0; 16])
        || scope.source_profile == scope.document.profile
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn text<'a>(rest: &mut &'a [u8], maximum: usize) -> Result<&'a str, Error> {
    check_text(field(rest, 1, maximum)?, maximum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RequestId, SessionId,
        prompt::{self, InitialOffer},
    };

    #[test]
    fn handoff_offer_preserves_review_scope_and_rejects_invalid_input() {
        let mut offer = Offer {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            scope: Scope {
                document: DocumentScope {
                    vault: VaultId([4; 16]),
                    resource: ResourceId([5; 16]),
                    profile: ProfileId([6; 16]),
                    mode: Mode::Edit,
                    user_label: "Owner",
                    application_label: "Review tool",
                    resource_label: "opaque document",
                    workspace_name: Some("Helper input"),
                    verify_for_ms: 1_500,
                    access_for_ms: 30_000,
                },
                source_profile: ProfileId([7; 16]),
                source_label: "Source editor",
                version: VersionId([8; 16]),
            },
            rp_id: "vault.example.invalid",
            credential: &[9; 16],
            prf_input: [10; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::Handoff(parsed)) = prompt::decode_initial_offer(&frame[..used]) else {
            panic!("expected handoff offer");
        };
        assert_eq!(parsed.binding, offer.binding);
        assert_eq!(parsed.scope.version, offer.scope.version);
        assert_eq!(parsed.scope.source_profile, offer.scope.source_profile);
        assert_eq!(parsed.scope.document.profile, offer.scope.document.profile);
        assert_eq!(parsed.scope.document.vault, offer.scope.document.vault);
        assert_eq!(
            parsed.scope.document.resource,
            offer.scope.document.resource
        );
        assert_eq!(parsed.scope.document.mode, Mode::Edit);
        assert_eq!(parsed.scope.source_label, "Source editor");
        assert_eq!(parsed.scope.document.application_label, "Review tool");
        assert_eq!(parsed.scope.document.workspace_name, Some("Helper input"));
        assert_eq!(parsed.scope.document.access_for_ms, 30_000);
        assert_eq!(parsed.credential, offer.credential);
        assert!(prompt::decode_offer(&frame[..used]).is_err());
        assert!(decode_offer(&frame[..used - 1]).is_err());
        assert!(decode_offer(&frame[..used + 1]).is_err());
        offer.scope.source_label = "unsafe\u{202e}label";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.scope.source_label = "Source editor";
        offer.scope.source_profile = offer.scope.document.profile;
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.scope.source_profile = ProfileId([7; 16]);
        offer.scope.version = VersionId([0; 16]);
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }
}
