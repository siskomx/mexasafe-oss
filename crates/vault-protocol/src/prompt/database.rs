//! Review the exact connector and operation set for a database session.

use crate::{ProfileId, ResourceId, VaultId, database::Access, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 25;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 48
    + 1
    + 8
    + 32
    + 12
    + 4 * MAX_LABEL_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub access: Access,
    pub user_label: &'a str,
    pub vault_label: &'a str,
    pub connector_label: &'a str,
    pub database_label: &'a str,
    pub verify_for_ms: u32,
    pub access_for_ms: u32,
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
    check_scope(scope)?;
    let access = scope.access.wire_tag();
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.vault_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.connector_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.database_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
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
            &scope.profile.0,
            &[access],
            &scope.verify_for_ms.to_le_bytes(),
            &scope.access_for_ms.to_le_bytes(),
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
    let profile = ProfileId(*take(&mut rest)?);
    let [tag] = *take::<1>(&mut rest)?;
    let access = Access::from_tag(tag).ok_or(Error::InvalidScope)?;
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let access_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let scope = Scope {
        vault,
        resource,
        profile,
        access,
        verify_for_ms,
        access_for_ms,
        user_label: text(&mut rest, MAX_LABEL_BYTES)?,
        vault_label: text(&mut rest, MAX_LABEL_BYTES)?,
        connector_label: text(&mut rest, MAX_LABEL_BYTES)?,
        database_label: text(&mut rest, MAX_LABEL_BYTES)?,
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
    if [scope.vault.0, scope.resource.0, scope.profile.0].contains(&[0; 16])
        || scope.verify_for_ms == 0
        || scope.access_for_ms < scope.verify_for_ms
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Operation, RequestId, SessionId,
        prompt::{self, InitialOffer},
    };

    #[test]
    fn database_offer_binds_exact_permissions_and_has_a_distinct_tag() {
        let mut offer = Offer {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            scope: Scope {
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
                profile: ProfileId([6; 16]),
                access: Access::Read,
                user_label: "Owner",
                vault_label: "Vault",
                connector_label: "Reports",
                database_label: "Quarterly report",
                verify_for_ms: 1_000,
                access_for_ms: 3_000,
            },
            rp_id: "vault.example.invalid",
            credential: &[7; 16],
            prf_input: [8; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        for access in Access::ALL {
            offer.scope.access = access;
            let used = encode_offer(&offer, &mut frame).unwrap();
            let Ok(InitialOffer::Database(decoded)) = prompt::decode_initial_offer(&frame[..used])
            else {
                panic!("expected database offer");
            };
            assert_eq!(decoded.binding, offer.binding);
            assert_eq!(decoded.scope, offer.scope);
            assert!(prompt::decode_offer(&frame[..used]).is_err());
            assert!(decode_offer(&frame[..used - 1]).is_err());
            frame[BINDING_BYTES + 48] = 9;
            assert!(decode_offer(&frame[..used]).is_err());
        }
        assert_eq!(
            Access::from_operations(&[Operation::DatabaseWrite]),
            Some(Access::Write)
        );
        assert!(Access::from_operations(&[Operation::DatabaseRead, Operation::Edit]).is_none());
        assert!(
            Access::from_operations(&[Operation::DatabaseWrite, Operation::DatabaseWrite])
                .is_none()
        );
    }
}
