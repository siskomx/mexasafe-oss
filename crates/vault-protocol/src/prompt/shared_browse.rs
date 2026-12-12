//! Approve discovery of grants in a verified shared vault.

use crate::{VaultId, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 33;
pub const MAX_OFFER_BYTES: usize =
    BINDING_BYTES + 16 + 4 + 32 + 8 + 2 * MAX_LABEL_BYTES + MAX_RP_BYTES + MAX_CREDENTIAL_BYTES;

pub struct Offer<'a> {
    pub binding: Binding,
    pub vault: VaultId,
    pub verify_for_ms: u32,
    pub user_label: &'a str,
    pub host_label: &'a str,
    pub rp_id: &'a str,
    pub credential: &'a [u8],
    pub prf_input: [u8; 32],
}

pub fn encode_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    if offer.vault.0 == [0; 16] || !(1..=60_000).contains(&offer.verify_for_ms) {
        return Err(Error::InvalidScope);
    }
    let values = [
        check_text(offer.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.host_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let lengths = values.map(|value| (value.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        OFFER,
        &[
            &offer.vault.0,
            &offer.verify_for_ms.to_le_bytes(),
            &offer.prf_input,
            &lengths[0],
            values[0],
            &lengths[1],
            values[1],
            &lengths[2],
            values[2],
            &lengths[3],
            values[3],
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
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    if vault.0 == [0; 16] || !(1..=60_000).contains(&verify_for_ms) {
        return Err(Error::InvalidScope);
    }
    let prf_input = *take(&mut rest)?;
    let user_label = check_text(field(&mut rest, 1, MAX_LABEL_BYTES)?, MAX_LABEL_BYTES)?;
    let host_label = check_text(field(&mut rest, 1, MAX_LABEL_BYTES)?, MAX_LABEL_BYTES)?;
    let rp_id = check_text(field(&mut rest, 1, MAX_RP_BYTES)?, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    require_end(rest)?;
    Ok(Offer {
        binding,
        vault,
        verify_for_ms,
        user_label,
        host_label,
        rp_id,
        credential,
        prf_input,
    })
}
