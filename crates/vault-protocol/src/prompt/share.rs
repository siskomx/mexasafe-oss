//! Role-specific local sharing approval on the pinned prompt connection.

use crate::{ResourceId, VaultId, broker::Mode, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 23;
pub const MAX_OFFER_BYTES: usize =
    BINDING_BYTES + 70 + 12 + 4 * MAX_LABEL_BYTES + MAX_RP_BYTES + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Owner,
    Recipient,
    Remove,
    RemoveHosted,
    ReinstateHosted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub role: Role,
    pub mode: Mode,
    pub verify_for_ms: u32,
    pub actor_label: &'a str,
    pub other_label: &'a str,
    pub vault_label: &'a str,
    pub resource_label: &'a str,
}

#[derive(Clone, Copy)]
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
    let role = match scope.role {
        Role::Owner => 1,
        Role::Recipient => 2,
        Role::Remove => 3,
        Role::RemoveHosted => 4,
        Role::ReinstateHosted => 5,
    };
    let mode = match scope.mode {
        Mode::View => 1,
        Mode::Edit => 2,
    };
    let labels = [
        scope.actor_label,
        scope.other_label,
        scope.vault_label,
        scope.resource_label,
    ]
    .map(str::as_bytes);
    for label in labels {
        check_text(label, MAX_LABEL_BYTES)?;
    }
    let fields = [
        labels[0],
        labels[1],
        labels[2],
        labels[3],
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let lengths = fields.map(|value| (value.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        OFFER,
        &[
            &scope.vault.0,
            &scope.resource.0,
            &[role, mode],
            &scope.verify_for_ms.to_le_bytes(),
            &offer.prf_input,
            &lengths[0],
            fields[0],
            &lengths[1],
            fields[1],
            &lengths[2],
            fields[2],
            &lengths[3],
            fields[3],
            &lengths[4],
            fields[4],
            &lengths[5],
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
    let [role, mode] = *take(&mut rest)?;
    let role = match role {
        1 => Role::Owner,
        2 => Role::Recipient,
        3 => Role::Remove,
        4 => Role::RemoveHosted,
        5 => Role::ReinstateHosted,
        _ => return Err(Error::InvalidScope),
    };
    let mode = match mode {
        1 => Mode::View,
        2 => Mode::Edit,
        _ => return Err(Error::InvalidScope),
    };
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let scope = Scope {
        vault,
        resource,
        role,
        mode,
        verify_for_ms,
        actor_label: text(&mut rest, MAX_LABEL_BYTES)?,
        other_label: text(&mut rest, MAX_LABEL_BYTES)?,
        vault_label: text(&mut rest, MAX_LABEL_BYTES)?,
        resource_label: text(&mut rest, MAX_LABEL_BYTES)?,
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
    if scope.vault.0 == [0; 16]
        || scope.resource.0 == [0; 16]
        || scope.verify_for_ms == 0
        || (matches!(scope.role, Role::RemoveHosted | Role::ReinstateHosted)
            && scope.mode != Mode::View)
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
        prompt::{self, InitialOffer, Reply},
    };

    #[test]
    fn sharing_offers_bind_exact_role_and_require_the_matching_reply_challenge() {
        let binding = Binding {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            challenge: [3; 32],
        };
        let mut offer = Offer {
            binding,
            scope: Scope {
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
                role: Role::Owner,
                mode: Mode::View,
                verify_for_ms: 6000,
                actor_label: "Sender",
                other_label: "Receiver",
                vault_label: "Local",
                resource_label: "Test.txt",
            },
            rp_id: "vault.example.invalid",
            credential: &[6; 16],
            prf_input: [7; 32],
        };
        let mut bytes = [0; MAX_OFFER_BYTES];
        for role in [Role::Owner, Role::Recipient, Role::Remove] {
            offer.scope.role = role;
            let used = encode_offer(&offer, &mut bytes).unwrap();
            let Ok(InitialOffer::Share(decoded)) = prompt::decode_initial_offer(&bytes[..used])
            else {
                panic!("expected share offer");
            };
            assert_eq!(decoded.scope, offer.scope);
            assert_eq!(decoded.binding, binding);
            assert_eq!(decoded.credential, offer.credential);
            assert!(prompt::migration::decode_offer(&bytes[..used]).is_err());
            assert!(decode_offer(&bytes[..used + 1]).is_err());
            bytes[BINDING_BYTES + 32] = 0;
            assert!(matches!(
                decode_offer(&bytes[..used]),
                Err(Error::InvalidScope)
            ));
        }
        let used = prompt::encode_reply(binding, Reply::Declined, &mut bytes).unwrap();
        assert!(matches!(
            prompt::decode_reply(
                Binding {
                    challenge: [8; 32],
                    ..binding
                },
                &bytes[..used]
            ),
            Err(Error::WrongBinding)
        ));
    }
}
