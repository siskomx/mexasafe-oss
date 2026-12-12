//! Selected-folder migration approval on the pinned prompt connection.

use crate::{VaultId, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 22;
pub(super) const COPY_OFFER: u8 = 205;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 80
    + 4
    + 8
    + 4
    + 32
    + 10
    + 3 * MAX_LABEL_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub collection: [u8; 16],
    pub key_id: [u8; 16],
    pub inventory: [u8; 32],
    pub entries: u32,
    pub bytes: u64,
    pub verify_for_ms: u32,
    pub user_label: &'a str,
    pub vault_label: &'a str,
    pub folder_label: &'a str,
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
    encode_kind(offer, output, OFFER)
}

pub fn encode_copy_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, COPY_OFFER)
}

fn encode_kind(offer: &Offer<'_>, output: &mut [u8], tag: u8) -> Result<usize, Error> {
    let scope = offer.scope;
    check_scope(scope)?;
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.vault_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.folder_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let lengths = fields.map(|value| (value.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        tag,
        &[
            &scope.vault.0,
            &scope.collection,
            &scope.key_id,
            &scope.inventory,
            &scope.entries.to_le_bytes(),
            &scope.bytes.to_le_bytes(),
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
        ],
        output,
    )
}

pub fn decode_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, OFFER)
}

pub fn decode_copy_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, COPY_OFFER)
}

fn decode_kind(bytes: &[u8], expected: u8) -> Result<Offer<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_OFFER_BYTES)?;
    if tag != expected {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let vault = VaultId(*take(&mut rest)?);
    let collection = *take(&mut rest)?;
    let key_id = *take(&mut rest)?;
    let inventory = *take(&mut rest)?;
    let entries = u32::from_le_bytes(*take(&mut rest)?);
    let bytes = u64::from_le_bytes(*take(&mut rest)?);
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let user_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let vault_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let folder_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    require_end(rest)?;
    let scope = Scope {
        vault,
        collection,
        key_id,
        inventory,
        entries,
        bytes,
        verify_for_ms,
        user_label,
        vault_label,
        folder_label,
    };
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
        || scope.collection == [0; 16]
        || scope.key_id == [0; 16]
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
    fn folder_offer_round_trips_and_cannot_be_decoded_as_document_import() {
        let mut offer = Offer {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            scope: Scope {
                vault: VaultId([4; 16]),
                collection: [5; 16],
                key_id: [6; 16],
                inventory: [7; 32],
                entries: 1_020,
                bytes: u64::from(u32::MAX) + 1,
                verify_for_ms: 30_000,
                user_label: "Operator",
                vault_label: "Local vault",
                folder_label: "Reviewed folder",
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 32],
            prf_input: [9; 32],
        };
        let mut bytes = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut bytes).unwrap();
        let Ok(InitialOffer::Migration(decoded)) = prompt::decode_initial_offer(&bytes[..used])
        else {
            panic!("expected migration offer");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert_eq!(decoded.scope, offer.scope);
        assert_eq!(decoded.rp_id, offer.rp_id);
        assert_eq!(decoded.credential, offer.credential);
        assert_eq!(decoded.prf_input, offer.prf_input);
        assert!(prompt::import::decode_offer(&bytes[..used]).is_err());
        assert!(decode_offer(&bytes[..used - 1]).is_err());
        assert!(decode_offer(&bytes[..used + 1]).is_err());
        let used = encode_copy_offer(&offer, &mut bytes).unwrap();
        let Ok(InitialOffer::FolderCopy(decoded)) = prompt::decode_initial_offer(&bytes[..used])
        else {
            panic!("expected folder copy offer");
        };
        assert_eq!(decoded.scope, offer.scope);
        assert_eq!(decoded.binding, offer.binding);
        assert!(decode_offer(&bytes[..used]).is_err());
        offer.scope.verify_for_ms = 0;
        assert_eq!(encode_offer(&offer, &mut bytes), Err(Error::InvalidScope));
    }
}
