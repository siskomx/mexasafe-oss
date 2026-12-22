//! Messages for a separate authenticated per-approval prompt. The transport
//! must authenticate both peers and wipe buffers containing an assertion.

use crate::{
    PROTOCOL_VERSION, ProfileId, RequestId, ResourceId, SessionId, VaultId, VersionId,
    broker::Mode, wire,
};

pub mod database;
pub mod document_change;
pub mod enrollment;
pub mod export;
pub mod folder;
pub mod handoff;
pub mod import;
pub mod migration;
pub mod share;
pub mod shared_browse;

const OFFER: u8 = 10;
const CHANGE_APPLICATION: u8 = 255;
const DECLINED: u8 = 11;
const ASSERTION: u8 = 12;
const HELLO: u8 = 13;
const RECEIVED: u8 = 14;
const METADATA_OFFER: u8 = 29;
const RENEWAL_OFFER: u8 = 34;
const HISTORY_PREVIEW_OFFER: u8 = 189;
const VERSIONED_OPEN_OFFER: u8 = 219;
const CHECKPOINT_OFFER: u8 = 252;
const SHARED_LOCAL_OFFER: u8 = 241;
const SHARED_HOST_OFFER: u8 = 242;
pub const MAX_HISTORY_PREVIEW_OFFER_BYTES: usize = MAX_OFFER_BYTES + 16;
pub const MAX_SHARED_VIEW_OFFER_BYTES: usize = MAX_OFFER_BYTES + MAX_LABEL_BYTES + 2;
pub const RECEIPT_BYTES: usize = BINDING_BYTES;
pub const HELLO_BYTES: usize = wire::HEADER + 16;
const BINDING_BYTES: usize = wire::HEADER + 16 + 32;
const MAX_LABEL_BYTES: usize = 255;
const MAX_WORKSPACE_NAME_BYTES: usize = 3 * crate::broker::export::MAX_NAME_UNITS;
const MAX_RP_BYTES: usize = 253;
pub const MAX_CREDENTIAL_BYTES: usize = 1023;
pub const MIN_AUTH_DATA_BYTES: usize = 37;
pub const MAX_AUTH_DATA_BYTES: usize = 16 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 72;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 48
    + 1
    + 8
    + 32
    + 5 * 2
    + 3 * MAX_LABEL_BYTES
    + 2
    + MAX_WORKSPACE_NAME_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES;
pub const MAX_REPLY_BYTES: usize =
    BINDING_BYTES + 32 + 3 * 2 + MAX_CREDENTIAL_BYTES + MAX_AUTH_DATA_BYTES + MAX_SIGNATURE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub id: RequestId,
    pub session: SessionId,
    pub challenge: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub mode: Mode,
    pub user_label: &'a str,
    pub application_label: &'a str,
    pub resource_label: &'a str,
    pub workspace_name: Option<&'a str>,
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

pub struct HistoryPreviewOffer<'a> {
    pub document: Offer<'a>,
    pub retained: VersionId,
}

pub struct VersionedOpenOffer<'a> {
    pub document: Offer<'a>,
    pub version: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedViewStage {
    Local,
    Host,
}

pub struct SharedViewOffer<'a> {
    pub document: Offer<'a>,
    pub host_label: &'a str,
    pub stage: SharedViewStage,
}

pub enum InitialOffer<'a> {
    Approval(Offer<'a>),
    Database(database::Offer<'a>),
    Enrollment(enrollment::Creation<'a>),
    Export(export::Offer<'a>),
    Folder(folder::Offer<'a>),
    Handoff(handoff::Offer<'a>),
    HistoryPreview(HistoryPreviewOffer<'a>),
    VersionedOpen(VersionedOpenOffer<'a>),
    Checkpoint(Offer<'a>),
    SharedView(SharedViewOffer<'a>),
    Metadata(Offer<'a>),
    Renewal(Offer<'a>),
    Import(import::Offer<'a>),
    FileCopy(import::Offer<'a>),
    CreateFile(import::Offer<'a>),
    CreateFolder(import::Offer<'a>),
    SqliteSetup(import::Offer<'a>),
    PostgresSetup(import::Offer<'a>),
    SqlServerSetup(import::Offer<'a>),
    Migration(migration::Offer<'a>),
    FolderCopy(migration::Offer<'a>),
    DocumentChange(document_change::Offer<'a>),
    Share(share::Offer<'a>),
    SharedBrowse(shared_browse::Offer<'a>),
}

pub fn decode_initial_offer(bytes: &[u8]) -> Result<InitialOffer<'_>, Error> {
    let (_, tag, _) = wire::split_header(bytes).map_err(Error::Wire)?;
    match tag {
        OFFER => decode_offer(bytes).map(InitialOffer::Approval),
        database::OFFER => database::decode_offer(bytes).map(InitialOffer::Database),
        enrollment::CREATE => enrollment::decode_creation(bytes).map(InitialOffer::Enrollment),
        export::OFFER => export::decode_offer(bytes).map(InitialOffer::Export),
        folder::OFFER
        | folder::NAVIGATION_OFFER
        | folder::APP_ACCESS_OFFER
        | folder::NAVIGATION_APP_ACCESS_OFFER => {
            folder::decode_offer(bytes).map(InitialOffer::Folder)
        }
        handoff::OFFER => handoff::decode_offer(bytes).map(InitialOffer::Handoff),
        HISTORY_PREVIEW_OFFER => {
            decode_history_preview_offer(bytes).map(InitialOffer::HistoryPreview)
        }
        VERSIONED_OPEN_OFFER => decode_versioned_open_offer(bytes).map(InitialOffer::VersionedOpen),
        CHECKPOINT_OFFER => decode_document_offer_frame(bytes, CHECKPOINT_OFFER)
            .map(|(offer, _)| InitialOffer::Checkpoint(offer)),
        SHARED_LOCAL_OFFER | SHARED_HOST_OFFER => {
            decode_shared_view_offer(bytes, tag).map(InitialOffer::SharedView)
        }
        METADATA_OFFER => decode_document_offer(bytes, METADATA_OFFER).map(InitialOffer::Metadata),
        RENEWAL_OFFER => decode_document_offer(bytes, RENEWAL_OFFER).map(InitialOffer::Renewal),
        import::OFFER => import::decode_offer(bytes).map(InitialOffer::Import),
        import::FILE_COPY => import::decode_file_copy(bytes).map(InitialOffer::FileCopy),
        import::CREATE_FILE => import::decode_create_file(bytes).map(InitialOffer::CreateFile),
        import::CREATE_FOLDER => {
            import::decode_create_folder(bytes).map(InitialOffer::CreateFolder)
        }
        import::SQLITE_SETUP => import::decode_sqlite_setup(bytes).map(InitialOffer::SqliteSetup),
        import::POSTGRES_SETUP => {
            import::decode_postgres_setup(bytes).map(InitialOffer::PostgresSetup)
        }
        import::SQL_SERVER_SETUP => {
            import::decode_sqlserver_setup(bytes).map(InitialOffer::SqlServerSetup)
        }
        migration::OFFER => migration::decode_offer(bytes).map(InitialOffer::Migration),
        migration::COPY_OFFER => migration::decode_copy_offer(bytes).map(InitialOffer::FolderCopy),
        document_change::RESTORE
        | document_change::DELETE
        | document_change::RESTORE_DELETED
        | document_change::APPROVE_COLLECTION_SAVE
        | document_change::COPY_COLLECTION
        | document_change::RESTORE_COLLECTION
        | document_change::APPROVE_PROTECTED_PROGRAMS
        | document_change::PROTECT_FOLDER
        | document_change::RESTORE_PROTECTED_FILE
        | document_change::ADD_PROTECTED_FOLDER
        | document_change::REMOVE_PROTECTED_FOLDER
        | document_change::ADD_ALLOWED_PROGRAM
        | document_change::REMOVE_ALLOWED_PROGRAM
        | document_change::STOP_PROTECTING_FOLDER
        | document_change::CHANGE_RETENTION
        | document_change::PURGE_HISTORY => {
            document_change::decode_offer(bytes).map(InitialOffer::DocumentChange)
        }
        share::OFFER => share::decode_offer(bytes).map(InitialOffer::Share),
        shared_browse::OFFER => shared_browse::decode_offer(bytes).map(InitialOffer::SharedBrowse),
        _ => Err(Error::Wire(wire::DecodeError::UnknownTag)),
    }
}

pub enum Reply<'a> {
    Declined,
    ChangeApplication,
    Assertion(Assertion<'a>),
}

pub struct Assertion<'a> {
    pub credential: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
    /// Sensitive native output. The service must never log this value.
    pub prf: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Wire(wire::DecodeError),
    InvalidLength,
    InvalidScope,
    InvalidField,
    WrongBinding,
}

pub fn encode_hello(session: SessionId) -> [u8; HELLO_BYTES] {
    let mut bytes = [0; HELLO_BYTES];
    bytes[..wire::HEADER].copy_from_slice(&wire::header(
        PROTOCOL_VERSION,
        RequestId([0; 16]),
        HELLO,
    ));
    bytes[wire::HEADER..].copy_from_slice(&session.0);
    bytes
}

pub fn check_hello(expected: SessionId, bytes: &[u8]) -> Result<(), Error> {
    let (id, tag, payload) = wire::split_header(bytes).map_err(Error::Wire)?;
    if id != RequestId([0; 16]) || tag != HELLO || payload != expected.0 || expected.0 == [0; 16] {
        return Err(Error::WrongBinding);
    }
    Ok(())
}

pub fn encode_receipt(binding: Binding) -> Result<[u8; RECEIPT_BYTES], Error> {
    let mut bytes = [0; RECEIPT_BYTES];
    write_frame(binding, RECEIVED, &[], &mut bytes)?;
    Ok(bytes)
}

pub fn check_receipt(expected: Binding, bytes: &[u8]) -> Result<(), Error> {
    let (binding, tag, payload) = frame(bytes, RECEIPT_BYTES)?;
    if binding != expected || tag != RECEIVED {
        return Err(Error::WrongBinding);
    }
    require_end(payload)
}

pub fn encode_shared_view_offer(
    offer: &SharedViewOffer<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let host = check_text(offer.host_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes();
    let tag = match offer.stage {
        SharedViewStage::Local => SHARED_LOCAL_OFFER,
        SharedViewStage::Host => SHARED_HOST_OFFER,
    };
    let limit = output
        .len()
        .checked_sub(host.len() + 2)
        .ok_or(Error::InvalidLength)?;
    let used = encode_document_offer(&offer.document, tag, None, &mut output[..limit])?;
    let end = used + host.len();
    output[used..end].copy_from_slice(host);
    output[end..end + 2].copy_from_slice(&(host.len() as u16).to_le_bytes());
    Ok(end + 2)
}

fn decode_shared_view_offer(bytes: &[u8], tag: u8) -> Result<SharedViewOffer<'_>, Error> {
    let (body, length) = bytes.split_last_chunk::<2>().ok_or(Error::InvalidLength)?;
    let end = body
        .len()
        .checked_sub(usize::from(u16::from_le_bytes(*length)))
        .ok_or(Error::InvalidLength)?;
    let (document, host) = body.split_at(end);
    Ok(SharedViewOffer {
        document: decode_document_offer(document, tag)?,
        host_label: check_text(host, MAX_LABEL_BYTES)?,
        stage: if tag == SHARED_LOCAL_OFFER {
            SharedViewStage::Local
        } else {
            SharedViewStage::Host
        },
    })
}

pub fn encode_checkpoint_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_document_offer(offer, CHECKPOINT_OFFER, None, output)
}

pub fn encode_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_document_offer(offer, OFFER, None, output)
}

pub fn encode_metadata_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_document_offer(offer, METADATA_OFFER, None, output)
}

pub fn encode_renewal_offer(offer: &Offer<'_>, output: &mut [u8]) -> Result<usize, Error> {
    encode_document_offer(offer, RENEWAL_OFFER, None, output)
}

pub fn encode_history_preview_offer(
    offer: &HistoryPreviewOffer<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    check_history_preview(offer.document.scope, offer.retained)?;
    encode_document_offer(
        &offer.document,
        HISTORY_PREVIEW_OFFER,
        Some(offer.retained),
        output,
    )
}

pub fn encode_versioned_open_offer(
    offer: &VersionedOpenOffer<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    if offer.version.0 == [0; 16] {
        return Err(Error::InvalidScope);
    }
    encode_document_offer(
        &offer.document,
        VERSIONED_OPEN_OFFER,
        Some(offer.version),
        output,
    )
}

fn encode_document_offer(
    offer: &Offer<'_>,
    tag: u8,
    version: Option<VersionId>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let scope = offer.scope;
    check_document_scope(scope, tag)?;
    let rp = check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?;
    let credential = check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?;
    let mode = match scope.mode {
        Mode::View => 1,
        Mode::Edit => 2,
    };
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.application_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(scope.resource_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        rp.as_bytes(),
        credential,
    ];
    let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
    let workspace_name = scope.workspace_name.map(str::as_bytes);
    let workspace_size = workspace_name.map(|name| (name.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        tag,
        &[
            &scope.vault.0,
            &scope.resource.0,
            &scope.profile.0,
            &[mode],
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
            version
                .as_ref()
                .map_or(&[][..], |version| version.0.as_slice()),
            workspace_size
                .as_ref()
                .map_or(&[][..], |size| size.as_slice()),
            workspace_name.unwrap_or_default(),
        ],
        output,
    )
}

pub fn decode_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    decode_document_offer(bytes, OFFER)
}

fn decode_document_offer(bytes: &[u8], expected_tag: u8) -> Result<Offer<'_>, Error> {
    decode_document_offer_frame(bytes, expected_tag).map(|(offer, _)| offer)
}

pub fn decode_history_preview_offer(bytes: &[u8]) -> Result<HistoryPreviewOffer<'_>, Error> {
    let (document, retained) = decode_document_offer_frame(bytes, HISTORY_PREVIEW_OFFER)?;
    let retained = retained.ok_or(Error::InvalidScope)?;
    check_history_preview(document.scope, retained)?;
    Ok(HistoryPreviewOffer { document, retained })
}

fn decode_versioned_open_offer(bytes: &[u8]) -> Result<VersionedOpenOffer<'_>, Error> {
    let (document, version) = decode_document_offer_frame(bytes, VERSIONED_OPEN_OFFER)?;
    let version = version
        .filter(|version| version.0 != [0; 16])
        .ok_or(Error::InvalidScope)?;
    Ok(VersionedOpenOffer { document, version })
}

fn check_history_preview(scope: Scope<'_>, retained: VersionId) -> Result<(), Error> {
    if scope.mode != Mode::View
        || [scope.vault.0, scope.resource.0, scope.profile.0, retained.0].contains(&[0; 16])
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn decode_document_offer_frame(
    bytes: &[u8],
    expected_tag: u8,
) -> Result<(Offer<'_>, Option<VersionId>), Error> {
    let maximum = if matches!(expected_tag, HISTORY_PREVIEW_OFFER | VERSIONED_OPEN_OFFER) {
        MAX_HISTORY_PREVIEW_OFFER_BYTES
    } else {
        MAX_OFFER_BYTES
    };
    let (binding, tag, mut rest) = frame(bytes, maximum)?;
    if tag != expected_tag {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let vault = VaultId(*take(&mut rest)?);
    let resource = ResourceId(*take(&mut rest)?);
    let profile = ProfileId(*take(&mut rest)?);
    let mode = match *take::<1>(&mut rest)? {
        [1] => Mode::View,
        [2] => Mode::Edit,
        _ => return Err(Error::InvalidScope),
    };
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let access_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let user_label = check_text(field(&mut rest, 1, MAX_LABEL_BYTES)?, MAX_LABEL_BYTES)?;
    let application_label = check_text(field(&mut rest, 1, MAX_LABEL_BYTES)?, MAX_LABEL_BYTES)?;
    let resource_label = check_text(field(&mut rest, 1, MAX_LABEL_BYTES)?, MAX_LABEL_BYTES)?;
    let rp_id = check_text(field(&mut rest, 1, MAX_RP_BYTES)?, MAX_RP_BYTES)?;
    let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
    let version = if matches!(tag, HISTORY_PREVIEW_OFFER | VERSIONED_OPEN_OFFER) {
        Some(VersionId(*take(&mut rest)?))
    } else {
        None
    };
    let scope = Scope {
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
    };
    check_document_scope(scope, tag)?;
    Ok((
        Offer {
            binding,
            scope,
            rp_id,
            credential,
            prf_input,
        },
        version,
    ))
}

pub fn encode_reply(binding: Binding, reply: Reply<'_>, output: &mut [u8]) -> Result<usize, Error> {
    if matches!(reply, Reply::ChangeApplication) {
        return write_frame(binding, CHANGE_APPLICATION, &[], output);
    }
    encode_assertion_reply(binding, reply, DECLINED, ASSERTION, output)
}

fn encode_assertion_reply(
    binding: Binding,
    reply: Reply<'_>,
    decline_tag: u8,
    assertion_tag: u8,
    output: &mut [u8],
) -> Result<usize, Error> {
    match reply {
        Reply::Declined => write_frame(binding, decline_tag, &[], output),
        Reply::ChangeApplication => Err(Error::Wire(wire::DecodeError::UnknownTag)),
        Reply::Assertion(assertion) => {
            let fields = [
                check_field(assertion.credential, 1, MAX_CREDENTIAL_BYTES)?,
                check_field(
                    assertion.authenticator_data,
                    MIN_AUTH_DATA_BYTES,
                    MAX_AUTH_DATA_BYTES,
                )?,
                check_field(assertion.signature, 1, MAX_SIGNATURE_BYTES)?,
            ];
            let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
            write_frame(
                binding,
                assertion_tag,
                &[
                    &sizes[0],
                    fields[0],
                    &sizes[1],
                    fields[1],
                    &sizes[2],
                    fields[2],
                    assertion.prf,
                ],
                output,
            )
        }
    }
}

pub fn decode_reply(expected: Binding, bytes: &[u8]) -> Result<Reply<'_>, Error> {
    if bytes.get(wire::HEADER - 1) == Some(&CHANGE_APPLICATION) {
        let (binding, _, rest) = frame(bytes, MAX_REPLY_BYTES)?;
        if binding != expected {
            return Err(Error::WrongBinding);
        }
        require_end(rest)?;
        return Ok(Reply::ChangeApplication);
    }
    decode_assertion_reply(expected, bytes, DECLINED, ASSERTION)
}

/// A stable name for the offer frame, for the operational log. It carries no
/// scope, label, or identifier from the offer. Unlisted offers report `other`.
pub fn offer_kind(offer: &[u8]) -> &'static str {
    match offer.get(wire::HEADER - 1) {
        Some(&OFFER) => "document",
        Some(&VERSIONED_OPEN_OFFER) => "document-version",
        Some(&METADATA_OFFER) => "metadata",
        Some(&RENEWAL_OFFER) => "renewal",
        Some(&HISTORY_PREVIEW_OFFER) => "history-preview",
        Some(&CHECKPOINT_OFFER) => "checkpoint",
        Some(&SHARED_LOCAL_OFFER | &SHARED_HOST_OFFER) => "shared-open",
        Some(&folder::OFFER) => "folder-names",
        Some(&folder::NAVIGATION_OFFER) => "folder-navigation",
        Some(&folder::APP_ACCESS_OFFER) | Some(&folder::NAVIGATION_APP_ACCESS_OFFER) => {
            "folder-apps"
        }
        Some(&database::OFFER) => "database",
        Some(&export::OFFER) => "export",
        Some(&handoff::OFFER) => "handoff",
        Some(&import::OFFER) => "import",
        Some(&share::OFFER) => "share",
        Some(&shared_browse::OFFER) => "shared-browse",
        Some(&migration::OFFER) => "migration",
        _ => "other",
    }
}

pub fn allows_application_change(offer: &[u8]) -> bool {
    matches!(
        offer.get(wire::HEADER - 1),
        Some(&OFFER | &VERSIONED_OPEN_OFFER)
    )
}

fn decode_assertion_reply(
    expected: Binding,
    bytes: &[u8],
    decline_tag: u8,
    assertion_tag: u8,
) -> Result<Reply<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_REPLY_BYTES)?;
    if binding != expected {
        return Err(Error::WrongBinding);
    }
    match tag {
        tag if tag == decline_tag => {
            require_end(rest)?;
            Ok(Reply::Declined)
        }
        tag if tag == assertion_tag => {
            let credential = field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?;
            let authenticator_data = field(&mut rest, MIN_AUTH_DATA_BYTES, MAX_AUTH_DATA_BYTES)?;
            let signature = field(&mut rest, 1, MAX_SIGNATURE_BYTES)?;
            let prf = take(&mut rest)?;
            require_end(rest)?;
            Ok(Reply::Assertion(Assertion {
                credential,
                authenticator_data,
                signature,
                prf,
            }))
        }
        _ => Err(Error::Wire(wire::DecodeError::UnknownTag)),
    }
}

fn frame(bytes: &[u8], maximum: usize) -> Result<(Binding, u8, &[u8]), Error> {
    if bytes.len() > maximum {
        return Err(Error::InvalidLength);
    }
    let (id, tag, mut rest) = wire::split_header(bytes).map_err(Error::Wire)?;
    let session = SessionId(*take(&mut rest)?);
    let challenge = *take(&mut rest)?;
    let binding = Binding {
        id,
        session,
        challenge,
    };
    check_binding(binding)?;
    Ok((binding, tag, rest))
}

fn write_frame(
    binding: Binding,
    tag: u8,
    pieces: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    check_binding(binding)?;
    let length = BINDING_BYTES + pieces.iter().map(|piece| piece.len()).sum::<usize>();
    let output = output.get_mut(..length).ok_or(Error::InvalidLength)?;
    let header = wire::header(PROTOCOL_VERSION, binding.id, tag);
    let fixed = [
        header.as_slice(),
        binding.session.0.as_slice(),
        binding.challenge.as_slice(),
    ];
    let mut remaining = output;
    for piece in fixed.into_iter().chain(pieces.iter().copied()) {
        let (destination, rest) = remaining.split_at_mut(piece.len());
        destination.copy_from_slice(piece);
        remaining = rest;
    }
    Ok(length)
}

fn check_binding(binding: Binding) -> Result<(), Error> {
    if binding.session.0 == [0; 16] || binding.challenge == [0; 32] {
        return Err(Error::WrongBinding);
    }
    Ok(())
}

fn check_scope(scope: Scope<'_>) -> Result<(), Error> {
    if scope.verify_for_ms == 0 || scope.verify_for_ms > scope.access_for_ms {
        return Err(Error::InvalidScope);
    }
    if scope
        .workspace_name
        .is_some_and(|name| !crate::broker::export::valid_windows_file_name(name))
    {
        return Err(Error::InvalidField);
    }
    Ok(())
}

fn decode_workspace_name(mut bytes: &[u8]) -> Result<Option<&str>, Error> {
    if bytes.is_empty() {
        Ok(None)
    } else {
        let name = check_text(
            field(&mut bytes, 1, MAX_WORKSPACE_NAME_BYTES)?,
            MAX_WORKSPACE_NAME_BYTES,
        )?;
        require_end(bytes)?;
        Ok(Some(name))
    }
}

fn check_document_scope(scope: Scope<'_>, tag: u8) -> Result<(), Error> {
    check_scope(scope)?;
    let shared = matches!(tag, SHARED_LOCAL_OFFER | SHARED_HOST_OFFER);
    if ((matches!(
        tag,
        METADATA_OFFER | RENEWAL_OFFER | VERSIONED_OPEN_OFFER | CHECKPOINT_OFFER
    ) || shared
        || scope.workspace_name.is_some())
        && [scope.vault.0, scope.resource.0, scope.profile.0].contains(&[0; 16]))
        || (tag == METADATA_OFFER && scope.mode != Mode::View)
        || (tag == CHECKPOINT_OFFER && scope.mode != Mode::Edit)
        || (matches!(tag, METADATA_OFFER | RENEWAL_OFFER) && scope.workspace_name.is_some())
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn field<'a>(input: &mut &'a [u8], minimum: usize, maximum: usize) -> Result<&'a [u8], Error> {
    let length = u16::from_le_bytes(*take(input)?) as usize;
    let (value, rest) = input.split_at_checked(length).ok_or(Error::InvalidLength)?;
    *input = rest;
    check_field(value, minimum, maximum)
}

fn check_field(input: &[u8], minimum: usize, maximum: usize) -> Result<&[u8], Error> {
    if !(minimum..=maximum).contains(&input.len()) {
        return Err(Error::InvalidLength);
    }
    Ok(input)
}

/// Check that deployment policy can display this label in an approval offer.
pub fn validate_label(label: &str) -> Result<(), Error> {
    check_text(label.as_bytes(), MAX_LABEL_BYTES).map(|_| ())
}

fn check_text(input: &[u8], maximum: usize) -> Result<&str, Error> {
    let text =
        std::str::from_utf8(check_field(input, 1, maximum)?).map_err(|_| Error::InvalidField)?;
    if text.trim() != text || text.chars().any(|character| {
        character.is_control() || matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
    }) {
        return Err(Error::InvalidField);
    }
    Ok(text)
}

fn take<'a, const N: usize>(input: &mut &'a [u8]) -> Result<&'a [u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::InvalidLength)?;
    *input = rest;
    Ok(value)
}

fn require_end(rest: &[u8]) -> Result<(), Error> {
    if !rest.is_empty() {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        id: RequestId([1; 16]),
        session: SessionId([2; 16]),
        challenge: [3; 32],
    };

    // ADR 0766 stage 6.
    #[test]
    fn offer_kind_names_each_offer_frame_without_reading_its_scope() {
        let frame = |tag: u8| {
            let mut bytes = vec![0; wire::HEADER];
            bytes[wire::HEADER - 1] = tag;
            bytes
        };
        for (tag, expected) in [
            (OFFER, "document"),
            (VERSIONED_OPEN_OFFER, "document-version"),
            (METADATA_OFFER, "metadata"),
            (RENEWAL_OFFER, "renewal"),
            (HISTORY_PREVIEW_OFFER, "history-preview"),
            (CHECKPOINT_OFFER, "checkpoint"),
            (SHARED_LOCAL_OFFER, "shared-open"),
            (SHARED_HOST_OFFER, "shared-open"),
            (folder::OFFER, "folder-names"),
            (folder::NAVIGATION_OFFER, "folder-navigation"),
            (folder::APP_ACCESS_OFFER, "folder-apps"),
            (folder::NAVIGATION_APP_ACCESS_OFFER, "folder-apps"),
            (database::OFFER, "database"),
            (export::OFFER, "export"),
            (handoff::OFFER, "handoff"),
            (import::OFFER, "import"),
            (share::OFFER, "share"),
            (shared_browse::OFFER, "shared-browse"),
            (migration::OFFER, "migration"),
        ] {
            assert_eq!(offer_kind(&frame(tag)), expected);
        }
        assert_eq!(offer_kind(&frame(255)), "other");
        assert_eq!(offer_kind(&[]), "other");
    }

    #[test]
    fn hello_only_addresses_the_expected_pending_session() {
        let hello = encode_hello(BINDING.session);
        assert_eq!(check_hello(BINDING.session, &hello), Ok(()));
        assert!(check_hello(SessionId([0; 16]), &encode_hello(SessionId([0; 16]))).is_err());
        assert!(check_hello(SessionId([9; 16]), &hello).is_err());
        assert!(check_hello(BINDING.session, &hello[..HELLO_BYTES - 1]).is_err());
        let mut forged = hello;
        forged[2] = 1;
        assert!(check_hello(BINDING.session, &forged).is_err());
        let receipt = encode_receipt(BINDING).unwrap();
        assert!(check_receipt(BINDING, &receipt).is_ok());
        assert!(
            check_receipt(
                Binding {
                    challenge: [8; 32],
                    ..BINDING
                },
                &receipt
            )
            .is_err()
        );
    }

    #[test]
    fn prompt_offer_preserves_the_scope_and_rejects_unsafe_labels() {
        let mut offer = Offer {
            binding: BINDING,
            scope: Scope {
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
                profile: ProfileId([6; 16]),
                mode: Mode::Edit,
                user_label: "Test User",
                application_label: "Mexasafe Editor",
                resource_label: "Résumé.txt",
                workspace_name: None,
                verify_for_ms: 100,
                access_for_ms: 200,
            },
            rp_id: "vault.example.invalid",
            credential: &[1, 2],
            prf_input: [7; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let size = encode_offer(&offer, &mut frame).unwrap();
        let parsed = decode_offer(&frame[..size]).unwrap();
        assert_eq!(parsed.binding, BINDING);
        assert_eq!(parsed.scope.vault, offer.scope.vault);
        assert_eq!(parsed.scope.resource, offer.scope.resource);
        assert_eq!(parsed.scope.profile, offer.scope.profile);
        assert_eq!(parsed.scope.mode, Mode::Edit);
        assert_eq!(parsed.scope.resource_label, "Résumé.txt");
        assert_eq!(parsed.scope.access_for_ms, 200);
        assert_eq!(parsed.credential, offer.credential);
        assert_eq!(parsed.prf_input, offer.prf_input);
        for end in 0..size {
            assert!(decode_offer(&frame[..end]).is_err());
        }
        assert!(decode_offer(&frame[..size + 1]).is_err());
        let mut versioned = vec![0; MAX_HISTORY_PREVIEW_OFFER_BYTES];
        let exact = VersionId([8; 16]);
        let used = encode_versioned_open_offer(
            &VersionedOpenOffer {
                document: parsed,
                version: exact,
            },
            &mut versioned,
        )
        .unwrap();
        let InitialOffer::VersionedOpen(approved) =
            decode_initial_offer(&versioned[..used]).unwrap()
        else {
            panic!("expected versioned open");
        };
        assert_eq!(approved.version, exact);
        assert_eq!(approved.document.scope.mode, Mode::Edit);
        versioned[used - 16..used].fill(0);
        assert!(decode_initial_offer(&versioned[..used]).is_err());
        offer.scope.workspace_name = Some("App input.opaque-format");
        let used = encode_offer(&offer, &mut frame).unwrap();
        let reviewed = decode_offer(&frame[..used]).unwrap();
        assert_eq!(reviewed.scope.workspace_name, offer.scope.workspace_name);
        assert_eq!(reviewed.scope.resource_label, offer.scope.resource_label);
        assert!(decode_offer(&frame[..used - 1]).is_err());
        assert_eq!(
            encode_renewal_offer(&offer, &mut frame),
            Err(Error::InvalidScope)
        );
        offer.scope.workspace_name = Some(r"Folder\Example");
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.scope.workspace_name = None;
        offer.scope.resource_label = "invoice\u{202e}txt.exe";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
        offer.scope.resource_label = "invoice.txt";
        offer.scope.verify_for_ms = 201;
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }

    #[test]
    fn shared_view_prompt_distinguishes_local_and_host_approval() {
        let mut offer = SharedViewOffer {
            document: Offer {
                binding: BINDING,
                scope: Scope {
                    vault: VaultId([4; 16]),
                    resource: ResourceId([5; 16]),
                    profile: ProfileId([6; 16]),
                    mode: Mode::View,
                    user_label: "Recipient",
                    application_label: "Approved reader",
                    resource_label: "Shared file",
                    workspace_name: None,
                    verify_for_ms: 100,
                    access_for_ms: 200,
                },
                rp_id: "vault.example.invalid",
                credential: &[1, 2],
                prf_input: [7; 32],
            },
            host_label: "main.example.invalid",
            stage: SharedViewStage::Local,
        };
        let mut frame = [0; MAX_SHARED_VIEW_OFFER_BYTES];
        for stage in [SharedViewStage::Local, SharedViewStage::Host] {
            offer.stage = stage;
            let used = encode_shared_view_offer(&offer, &mut frame).unwrap();
            let Ok(InitialOffer::SharedView(parsed)) = decode_initial_offer(&frame[..used]) else {
                panic!("expected shared-file approval")
            };
            assert_eq!(parsed.stage, stage);
            assert_eq!(parsed.host_label, offer.host_label);
            assert_eq!(parsed.document.scope.profile, offer.document.scope.profile);
            assert!(decode_initial_offer(&frame[..used - 1]).is_err());
            assert!(decode_offer(&frame[..used]).is_err());
        }
        offer.document.scope.mode = Mode::Edit;
        offer.document.scope.workspace_name = Some("Working file");
        let used = encode_shared_view_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::SharedView(parsed)) = decode_initial_offer(&frame[..used]) else {
            panic!("expected shared edit approval")
        };
        assert_eq!(parsed.document.scope.mode, Mode::Edit);
        assert_eq!(parsed.document.scope.workspace_name, Some("Working file"));
        offer.document.scope.workspace_name = Some("..");
        assert_eq!(
            encode_shared_view_offer(&offer, &mut frame),
            Err(Error::InvalidField)
        );
    }

    #[test]
    fn metadata_prompt_is_a_distinct_bound_ceremony() {
        let mut offer = Offer {
            binding: BINDING,
            scope: Scope {
                vault: VaultId([4; 16]),
                resource: ResourceId([5; 16]),
                profile: ProfileId([6; 16]),
                mode: Mode::View,
                user_label: "Owner",
                application_label: "Protected browser",
                resource_label: "Opaque document",
                workspace_name: None,
                verify_for_ms: 100,
                access_for_ms: 200,
            },
            rp_id: "vault.example.invalid",
            credential: &[1, 2],
            prf_input: [7; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let size = encode_metadata_offer(&offer, &mut frame).unwrap();
        assert!(!allows_application_change(&frame[..size]));
        let Ok(InitialOffer::Metadata(parsed)) = decode_initial_offer(&frame[..size]) else {
            panic!("expected metadata offer");
        };
        assert_eq!(parsed.binding, offer.binding);
        assert_eq!(parsed.scope.resource, offer.scope.resource);
        assert_eq!(parsed.scope.profile, offer.scope.profile);
        assert!(decode_offer(&frame[..size]).is_err());
        frame[BINDING_BYTES + 48] = 2;
        assert!(matches!(
            decode_initial_offer(&frame[..size]),
            Err(Error::InvalidScope)
        ));
        offer.scope.mode = Mode::Edit;
        assert_eq!(
            encode_metadata_offer(&offer, &mut frame),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn application_change_reply_carries_only_the_exact_binding() {
        let mut frame = [0; MAX_REPLY_BYTES];
        let size = encode_reply(BINDING, Reply::ChangeApplication, &mut frame).unwrap();
        assert_eq!(size, BINDING_BYTES);
        assert!(matches!(
            decode_reply(BINDING, &frame[..size]),
            Ok(Reply::ChangeApplication)
        ));
        assert!(matches!(
            decode_reply(
                Binding {
                    challenge: [9; 32],
                    ..BINDING
                },
                &frame[..size]
            ),
            Err(Error::WrongBinding)
        ));
        assert!(decode_reply(BINDING, &frame[..size + 1]).is_err());
    }

    #[test]
    fn assertion_reply_requires_exact_correlation_and_bounds() {
        let mut frame = [0; MAX_REPLY_BYTES];
        let signature = [1; MAX_SIGNATURE_BYTES];
        let auth = [2; MAX_AUTH_DATA_BYTES];
        let credential = [3; MAX_CREDENTIAL_BYTES];
        let prf = [4; 32];
        let size = encode_reply(
            BINDING,
            Reply::Assertion(Assertion {
                credential: &credential,
                authenticator_data: &auth,
                signature: &signature,
                prf: &prf,
            }),
            &mut frame,
        )
        .unwrap();
        assert_eq!(size, MAX_REPLY_BYTES);
        let Reply::Assertion(assertion) = decode_reply(BINDING, &frame).unwrap() else {
            panic!("missing assertion");
        };
        assert_eq!(assertion.prf, &prf);
        assert_eq!(assertion.signature, signature);
        for other in [
            Binding {
                session: SessionId([7; 16]),
                ..BINDING
            },
            Binding {
                id: RequestId([8; 16]),
                ..BINDING
            },
            Binding {
                challenge: [9; 32],
                ..BINDING
            },
        ] {
            assert!(matches!(
                decode_reply(other, &frame),
                Err(Error::WrongBinding)
            ));
        }
        assert!(decode_reply(BINDING, &frame[..size - 1]).is_err());
        let size = encode_reply(BINDING, Reply::Declined, &mut frame).unwrap();
        assert!(matches!(
            decode_reply(BINDING, &frame[..size]),
            Ok(Reply::Declined)
        ));
        assert!(decode_reply(BINDING, &frame[..size + 1]).is_err());
    }
}
