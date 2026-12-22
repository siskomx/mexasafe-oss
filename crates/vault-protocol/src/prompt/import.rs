//! First-document import approval on the pinned prompt connection.

use crate::{ResourceId, VaultId, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const OFFER: u8 = 21;
pub(super) const SQLITE_SETUP: u8 = 24;
pub(super) const POSTGRES_SETUP: u8 = 26;
pub(super) const SQL_SERVER_SETUP: u8 = 220;
pub(super) const FILE_COPY: u8 = 195;
pub(super) const CREATE_FILE: u8 = 203;
pub(super) const CREATE_FOLDER: u8 = 204;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 64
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
    pub resource: ResourceId,
    pub length: u64,
    pub verify_for_ms: u32,
    pub user_label: &'a str,
    pub vault_label: &'a str,
    pub document_label: &'a str,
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

pub fn encode_file_copy(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, FILE_COPY)
}

pub fn decode_file_copy(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, FILE_COPY)
}

pub fn encode_create_file(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, CREATE_FILE)
}

pub fn decode_create_file(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, CREATE_FILE)
}

pub fn encode_create_folder(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, CREATE_FOLDER)
}

pub fn decode_create_folder(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, CREATE_FOLDER)
}

pub fn encode_sqlite_setup(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, SQLITE_SETUP)
}

pub fn encode_sqlserver_setup(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, SQL_SERVER_SETUP)
}

pub fn encode_postgres_setup(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_kind(offer, output, POSTGRES_SETUP)
}

fn encode_kind(offer: &Offer<'_>, output: &mut [u8], tag: u8) -> Result<usize, Error> {
    let scope = offer.scope;
    check_scope(scope, tag)?;
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.vault_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.document_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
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
            &scope.resource.0,
            &scope.length.to_le_bytes(),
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

pub fn decode_sqlite_setup(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, SQLITE_SETUP)
}

pub fn decode_sqlserver_setup(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, SQL_SERVER_SETUP)
}

pub fn decode_postgres_setup(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_kind(bytes, POSTGRES_SETUP)
}

fn decode_kind(bytes: &[u8], expected: u8) -> Result<Offer<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_OFFER_BYTES)?;
    if tag != expected {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let vault = VaultId(*take(&mut rest)?);
    let collection = *take(&mut rest)?;
    let key_id = *take(&mut rest)?;
    let resource = ResourceId(*take(&mut rest)?);
    let length = u64::from_le_bytes(*take(&mut rest)?);
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let user_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let vault_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let document_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    require_end(rest)?;
    let scope = Scope {
        vault,
        collection,
        key_id,
        resource,
        length,
        verify_for_ms,
        user_label,
        vault_label,
        document_label,
    };
    check_scope(scope, tag)?;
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

fn check_scope(scope: Scope<'_>, tag: u8) -> Result<(), Error> {
    if scope.vault.0 == [0; 16]
        || scope.collection == [0; 16]
        || scope.key_id == [0; 16]
        || scope.resource.0 == [0; 16]
        || scope.verify_for_ms == 0
        || (matches!(
            tag,
            SQLITE_SETUP | POSTGRES_SETUP | SQL_SERVER_SETUP | CREATE_FILE | CREATE_FOLDER
        ) && scope.length != 0)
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
    fn import_prompt_uses_a_distinct_exact_offer_and_correlated_response() {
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
                resource: ResourceId([7; 16]),
                length: 1024,
                verify_for_ms: 30_000,
                user_label: "Operator",
                vault_label: "Local vault",
                document_label: "draft.txt",
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 32],
            prf_input: [9; 32],
        };
        let mut bytes = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut bytes).unwrap();
        let Ok(InitialOffer::Import(decoded)) = prompt::decode_initial_offer(&bytes[..used]) else {
            panic!("expected import offer");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert_eq!(decoded.scope, offer.scope);
        assert_eq!(decoded.rp_id, offer.rp_id);
        assert_eq!(decoded.credential, offer.credential);
        assert_eq!(decoded.prf_input, offer.prf_input);
        assert!(prompt::decode_offer(&bytes[..used]).is_err());
        assert!(decode_offer(&bytes[..used - 1]).is_err());
        assert!(decode_offer(&bytes[..used + 1]).is_err());
        let size = prompt::encode_reply(offer.binding, Reply::Declined, &mut bytes).unwrap();
        assert!(matches!(
            prompt::decode_reply(offer.binding, &bytes[..size]),
            Ok(Reply::Declined)
        ));
        assert!(matches!(
            prompt::decode_reply(
                Binding {
                    challenge: [10; 32],
                    ..offer.binding
                },
                &bytes[..size]
            ),
            Err(Error::WrongBinding)
        ));
        offer.scope.verify_for_ms = 0;
        assert_eq!(encode_offer(&offer, &mut bytes), Err(Error::InvalidScope));
    }
    #[test]
    fn sqlite_setup_uses_a_distinct_prompt_without_a_source_file_length() {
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
                resource: ResourceId([7; 16]),
                length: 0,
                verify_for_ms: 3000,
                user_label: "Owner",
                vault_label: "Vault",
                document_label: "Quarterly report",
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 16],
            prf_input: [9; 32],
        };
        let mut bytes = [0; MAX_OFFER_BYTES];
        let used = encode_sqlite_setup(&offer, &mut bytes).unwrap();
        let Ok(InitialOffer::SqliteSetup(decoded)) = prompt::decode_initial_offer(&bytes[..used])
        else {
            panic!("expected SQLite setup offer");
        };
        assert_eq!(decoded.scope, offer.scope);
        assert_eq!(decoded.binding, offer.binding);
        assert!(decode_offer(&bytes[..used]).is_err());
        assert!(decode_sqlite_setup(&bytes[..used - 1]).is_err());
        assert!(decode_postgres_setup(&bytes[..used]).is_err());
        let used = encode_postgres_setup(&offer, &mut bytes).unwrap();
        let Ok(InitialOffer::PostgresSetup(decoded)) = prompt::decode_initial_offer(&bytes[..used])
        else {
            panic!("expected PostgreSQL setup offer");
        };
        assert_eq!(decoded.scope, offer.scope);
        assert_eq!(decoded.binding, offer.binding);
        assert!(decode_sqlite_setup(&bytes[..used]).is_err());
        assert!(decode_postgres_setup(&bytes[..used - 1]).is_err());
        let used = encode_sqlserver_setup(&offer, &mut bytes).unwrap();
        assert!(matches!(
            prompt::decode_initial_offer(&bytes[..used]),
            Ok(InitialOffer::SqlServerSetup(_))
        ));
        assert!(decode_postgres_setup(&bytes[..used]).is_err());
        assert!(decode_sqlserver_setup(&bytes[..used - 1]).is_err());
        offer.scope.length = 1;
        assert!(encode_sqlserver_setup(&offer, &mut bytes).is_err());
        assert!(encode_sqlite_setup(&offer, &mut bytes).is_err());
        assert!(encode_postgres_setup(&offer, &mut bytes).is_err());
        let used = encode_offer(&offer, &mut bytes).unwrap();
        assert!(decode_sqlite_setup(&bytes[..used]).is_err());
    }
}
