//! Review a one-use change to a document or its collection history.

use std::num::NonZeroU64;

use crate::{
    ProfileId, ResourceId, VaultId, VersionId,
    broker::import::{MAX_SOURCE_BYTES, valid_source_path},
    wire,
};

use super::{
    BINDING_BYTES, Binding, Error, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES, MAX_RP_BYTES,
    check_field, check_text, field, frame, require_end, take, write_frame,
};

pub(super) const RESTORE: u8 = 30;
pub(super) const DELETE: u8 = 31;
pub(super) const RESTORE_DELETED: u8 = 32;
pub(super) const APPROVE_COLLECTION_SAVE: u8 = 35;
pub(super) const COPY_COLLECTION: u8 = 45;
pub(super) const RESTORE_COLLECTION: u8 = 36;
pub(super) const APPROVE_PROTECTED_PROGRAMS: u8 = 37;
pub(super) const PROTECT_FOLDER: u8 = 38;
pub(super) const RESTORE_PROTECTED_FILE: u8 = 39;
pub(super) const ADD_PROTECTED_FOLDER: u8 = 40;
pub(super) const REMOVE_PROTECTED_FOLDER: u8 = 41;
pub(super) const ADD_ALLOWED_PROGRAM: u8 = 42;
pub(super) const REMOVE_ALLOWED_PROGRAM: u8 = 43;
pub(super) const STOP_PROTECTING_FOLDER: u8 = 44;
pub(super) const CHANGE_RETENTION: u8 = 253;
pub(super) const PURGE_HISTORY: u8 = 254;
pub const MAX_PROGRAM_REVIEW_BYTES: usize = 8 * 1024;
pub const MAX_OFFER_BYTES: usize = BINDING_BYTES
    + 80
    + 20
    + 4
    + 32
    + 10
    + MAX_LABEL_BYTES
    + MAX_SOURCE_BYTES
    + MAX_PROGRAM_REVIEW_BYTES
    + MAX_RP_BYTES
    + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CollectionChangeSummary {
    pub rewritten: u32,
    pub renamed: u32,
    pub removed: u32,
    pub signature_changes: u32,
    pub newly_encrypted: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedPolicyChange {
    AddFolder,
    RemoveFolder,
    AddProgram,
    RemoveProgram,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Restore {
        retained: VersionId,
        current: VersionId,
    },
    Delete {
        current: VersionId,
    },
    RestoreDeleted {
        retained: VersionId,
        removed: VersionId,
    },
    ChangeRetention {
        collection: [u8; 16],
        previous_minimum: Option<NonZeroU64>,
        proposed_minimum: Option<NonZeroU64>,
    },
    PurgeHistory {
        collection: [u8; 16],
        oldest: u64,
        current: u64,
        retain_from: u64,
        minimum: NonZeroU64,
    },
    ApproveCollectionSave {
        collection: [u8; 16],
        base_sequence: u64,
        summary: CollectionChangeSummary,
    },
    CopyCollection {
        collection: [u8; 16],
        current: u64,
        retained: u64,
    },
    RestoreCollection {
        collection: [u8; 16],
        current: u64,
        retained: u64,
    },
    ApproveProtectedPrograms {
        digest: [u8; 32],
        convert: bool,
    },
    RestoreProtectedFile {
        collection: [u8; 16],
        current: u64,
        retained: u64,
    },
    EditProtectedPolicy {
        change: ProtectedPolicyChange,
        digest: [u8; 32],
    },
    StopProtectingFolder {
        digest: [u8; 32],
        files: u64,
        bytes: u64,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub action: Action,
    pub user_label: &'a str,
    pub application_label: &'a str,
    pub document_label: &'a str,
    pub verify_for_ms: u32,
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
    let mut extra = [0; 20];
    let (tag, retained, base) = match scope.action {
        Action::Restore { retained, current } => (RESTORE, retained.0, current.0),
        Action::Delete { current } => (DELETE, [0; 16], current.0),
        Action::RestoreDeleted { retained, removed } => (RESTORE_DELETED, retained.0, removed.0),
        Action::ChangeRetention {
            collection,
            previous_minimum,
            proposed_minimum,
        } => {
            let mut rule = [0; 16];
            rule[..8].copy_from_slice(&previous_minimum.map_or(0, NonZeroU64::get).to_le_bytes());
            rule[8..].copy_from_slice(&proposed_minimum.map_or(0, NonZeroU64::get).to_le_bytes());
            (CHANGE_RETENTION, collection, rule)
        }
        Action::PurgeHistory {
            collection,
            oldest,
            current,
            retain_from,
            minimum,
        } => {
            let mut boundary = [0; 16];
            boundary[..8].copy_from_slice(&oldest.to_le_bytes());
            boundary[8..].copy_from_slice(&retain_from.to_le_bytes());
            extra[..8].copy_from_slice(&current.to_le_bytes());
            extra[8..16].copy_from_slice(&minimum.get().to_le_bytes());
            (PURGE_HISTORY, collection, boundary)
        }
        Action::ApproveCollectionSave {
            collection,
            base_sequence,
            summary,
        } => {
            let mut base = [0; 16];
            base[..8].copy_from_slice(&base_sequence.to_le_bytes());
            let counts = [
                summary.rewritten,
                summary.renamed,
                summary.removed,
                summary.signature_changes,
                summary.newly_encrypted,
            ];
            for (bytes, count) in extra.chunks_exact_mut(4).zip(counts) {
                bytes.copy_from_slice(&count.to_le_bytes());
            }
            (APPROVE_COLLECTION_SAVE, collection, base)
        }
        Action::CopyCollection {
            collection,
            current,
            retained,
        }
        | Action::RestoreCollection {
            collection,
            current,
            retained,
        } => {
            let mut revisions = [0; 16];
            revisions[..8].copy_from_slice(&current.to_le_bytes());
            revisions[8..].copy_from_slice(&retained.to_le_bytes());
            let command = if matches!(scope.action, Action::CopyCollection { .. }) {
                COPY_COLLECTION
            } else {
                RESTORE_COLLECTION
            };
            (command, collection, revisions)
        }
        Action::ApproveProtectedPrograms { digest, convert } => (
            if convert {
                PROTECT_FOLDER
            } else {
                APPROVE_PROTECTED_PROGRAMS
            },
            digest[..16].try_into().expect("first digest half"),
            digest[16..].try_into().expect("second digest half"),
        ),
        Action::RestoreProtectedFile {
            collection,
            current,
            retained,
        } => {
            let mut revisions = [0; 16];
            revisions[..8].copy_from_slice(&current.to_le_bytes());
            revisions[8..].copy_from_slice(&retained.to_le_bytes());
            (RESTORE_PROTECTED_FILE, collection, revisions)
        }
        Action::EditProtectedPolicy { change, digest } => {
            let tag = match change {
                ProtectedPolicyChange::AddFolder => ADD_PROTECTED_FOLDER,
                ProtectedPolicyChange::RemoveFolder => REMOVE_PROTECTED_FOLDER,
                ProtectedPolicyChange::AddProgram => ADD_ALLOWED_PROGRAM,
                ProtectedPolicyChange::RemoveProgram => REMOVE_ALLOWED_PROGRAM,
            };
            let (first, last) = digest.split_at(16);
            (
                tag,
                first.try_into().expect("first digest half"),
                last.try_into().expect("second digest half"),
            )
        }
        Action::StopProtectingFolder {
            digest,
            files,
            bytes,
        } => {
            extra[..8].copy_from_slice(&files.to_le_bytes());
            extra[8..16].copy_from_slice(&bytes.to_le_bytes());
            (
                STOP_PROTECTING_FOLDER,
                digest[..16].try_into().expect("first digest half"),
                digest[16..].try_into().expect("second digest half"),
            )
        }
    };
    let extra = match tag {
        PURGE_HISTORY | STOP_PROTECTING_FOLDER => &extra[..16],
        APPROVE_COLLECTION_SAVE => &extra[..],
        _ => &[],
    };
    let fields = [
        check_text(scope.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        scope.application_label.as_bytes(),
        scope.document_label.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
        check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?,
    ];
    let sizes = fields.map(|value| (value.len() as u16).to_le_bytes());
    write_frame(
        offer.binding,
        tag,
        &[
            &scope.vault.0,
            &scope.resource.0,
            &scope.profile.0,
            &retained,
            &base,
            extra,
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
        ],
        output,
    )
}

pub fn decode_offer(bytes: &[u8]) -> Result<Offer<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_OFFER_BYTES)?;
    let vault = VaultId(*take(&mut rest)?);
    let resource = ResourceId(*take(&mut rest)?);
    let profile = ProfileId(*take(&mut rest)?);
    let retained = VersionId(*take(&mut rest)?);
    let base = VersionId(*take(&mut rest)?);
    let action = match tag {
        RESTORE => Action::Restore {
            retained,
            current: base,
        },
        DELETE if retained.0 == [0; 16] => Action::Delete { current: base },
        DELETE => return Err(Error::InvalidScope),
        RESTORE_DELETED => Action::RestoreDeleted {
            retained,
            removed: base,
        },
        CHANGE_RETENTION => {
            let mut rule = base.0.as_slice();
            Action::ChangeRetention {
                collection: retained.0,
                previous_minimum: NonZeroU64::new(u64::from_le_bytes(*take(&mut rule)?)),
                proposed_minimum: NonZeroU64::new(u64::from_le_bytes(*take(&mut rule)?)),
            }
        }
        PURGE_HISTORY => {
            let mut boundary = base.0.as_slice();
            Action::PurgeHistory {
                collection: retained.0,
                oldest: u64::from_le_bytes(*take(&mut boundary)?),
                retain_from: u64::from_le_bytes(*take(&mut boundary)?),
                current: u64::from_le_bytes(*take(&mut rest)?),
                minimum: NonZeroU64::new(u64::from_le_bytes(*take(&mut rest)?))
                    .ok_or(Error::InvalidScope)?,
            }
        }
        APPROVE_COLLECTION_SAVE => {
            let mut boundary = base.0.as_slice();
            let base_sequence = u64::from_le_bytes(*take(&mut boundary)?);
            if *take::<8>(&mut boundary)? != [0; 8] {
                return Err(Error::InvalidScope);
            }
            Action::ApproveCollectionSave {
                collection: retained.0,
                base_sequence,
                summary: CollectionChangeSummary {
                    rewritten: u32::from_le_bytes(*take(&mut rest)?),
                    renamed: u32::from_le_bytes(*take(&mut rest)?),
                    removed: u32::from_le_bytes(*take(&mut rest)?),
                    signature_changes: u32::from_le_bytes(*take(&mut rest)?),
                    newly_encrypted: u32::from_le_bytes(*take(&mut rest)?),
                },
            }
        }
        COPY_COLLECTION => {
            let mut revisions = base.0.as_slice();
            Action::CopyCollection {
                collection: retained.0,
                current: u64::from_le_bytes(*take(&mut revisions)?),
                retained: u64::from_le_bytes(*take(&mut revisions)?),
            }
        }
        RESTORE_COLLECTION => {
            let mut revisions = base.0.as_slice();
            Action::RestoreCollection {
                collection: retained.0,
                current: u64::from_le_bytes(*take(&mut revisions)?),
                retained: u64::from_le_bytes(*take(&mut revisions)?),
            }
        }
        APPROVE_PROTECTED_PROGRAMS | PROTECT_FOLDER => {
            let mut digest = [0; 32];
            digest[..16].copy_from_slice(&retained.0);
            digest[16..].copy_from_slice(&base.0);
            Action::ApproveProtectedPrograms {
                digest,
                convert: tag == PROTECT_FOLDER,
            }
        }
        RESTORE_PROTECTED_FILE => {
            let mut revisions = base.0.as_slice();
            Action::RestoreProtectedFile {
                collection: retained.0,
                current: u64::from_le_bytes(*take(&mut revisions)?),
                retained: u64::from_le_bytes(*take(&mut revisions)?),
            }
        }
        ADD_PROTECTED_FOLDER
        | REMOVE_PROTECTED_FOLDER
        | ADD_ALLOWED_PROGRAM
        | REMOVE_ALLOWED_PROGRAM => {
            let change = match tag {
                ADD_PROTECTED_FOLDER => ProtectedPolicyChange::AddFolder,
                REMOVE_PROTECTED_FOLDER => ProtectedPolicyChange::RemoveFolder,
                ADD_ALLOWED_PROGRAM => ProtectedPolicyChange::AddProgram,
                _ => ProtectedPolicyChange::RemoveProgram,
            };
            let mut digest = [0; 32];
            digest[..16].copy_from_slice(&retained.0);
            digest[16..].copy_from_slice(&base.0);
            Action::EditProtectedPolicy { change, digest }
        }
        STOP_PROTECTING_FOLDER => {
            let mut digest = [0; 32];
            digest[..16].copy_from_slice(&retained.0);
            digest[16..].copy_from_slice(&base.0);
            Action::StopProtectingFolder {
                digest,
                files: u64::from_le_bytes(*take(&mut rest)?),
                bytes: u64::from_le_bytes(*take(&mut rest)?),
            }
        }
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    };
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let prf_input = *take(&mut rest)?;
    let scope = Scope {
        vault,
        resource,
        profile,
        action,
        verify_for_ms,
        user_label: text(&mut rest, MAX_LABEL_BYTES)?,
        application_label: text(&mut rest, application_label_limit(action))?,
        document_label: if matches!(action, Action::ApproveProtectedPrograms { .. }) {
            std::str::from_utf8(field(&mut rest, 1, MAX_PROGRAM_REVIEW_BYTES)?)
                .map_err(|_| Error::InvalidScope)?
        } else {
            text(&mut rest, MAX_LABEL_BYTES)?
        },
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
    let valid_action = match scope.action {
        Action::Restore { retained, current } => {
            retained.0 != [0; 16] && current.0 != [0; 16] && retained != current
        }
        Action::Delete { current } => current.0 != [0; 16],
        Action::RestoreDeleted { retained, removed } => {
            retained.0 != [0; 16] && removed.0 != [0; 16]
        }
        Action::ChangeRetention {
            collection,
            previous_minimum,
            proposed_minimum,
        } => {
            collection != [0; 16]
                && previous_minimum != proposed_minimum
                && [previous_minimum, proposed_minimum]
                    .into_iter()
                    .flatten()
                    .all(|minimum| minimum.get() <= i64::MAX as u64)
        }
        Action::PurgeHistory {
            collection,
            oldest,
            current,
            retain_from,
            minimum,
        } => {
            collection != [0; 16]
                && oldest > 0
                && oldest < retain_from
                && retain_from <= current
                && current <= i64::MAX as u64
                && current - retain_from + 1 >= minimum.get()
        }
        Action::ApproveCollectionSave {
            collection,
            base_sequence,
            summary,
        } => {
            collection != [0; 16]
                && (1..=i64::MAX as u64).contains(&base_sequence)
                && summary != CollectionChangeSummary::default()
                && summary.signature_changes <= summary.rewritten
                && summary.newly_encrypted <= summary.rewritten
        }
        Action::CopyCollection {
            collection,
            current,
            retained,
        }
        | Action::RestoreCollection {
            collection,
            current,
            retained,
        } => {
            collection != [0; 16] && retained > 0 && retained < current && current < i64::MAX as u64
        }
        Action::ApproveProtectedPrograms { digest, .. } => {
            digest != [0; 32]
                && valid_source_path(scope.application_label)
                && valid_program_review(scope.document_label)
        }
        Action::RestoreProtectedFile {
            collection,
            current,
            retained,
        } => {
            collection != [0; 16]
                && retained > 0
                && retained < current
                && current < i64::MAX as u64
                && valid_source_path(scope.application_label)
        }
        Action::EditProtectedPolicy { change, digest } => {
            digest != [0; 32]
                && valid_source_path(scope.application_label)
                && match change {
                    ProtectedPolicyChange::AddFolder | ProtectedPolicyChange::RemoveFolder => true,
                    ProtectedPolicyChange::AddProgram | ProtectedPolicyChange::RemoveProgram => {
                        scope.document_label.len() == 64
                            && scope
                                .document_label
                                .bytes()
                                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                            && scope.document_label.bytes().any(|byte| byte != b'0')
                    }
                }
        }
        Action::StopProtectingFolder {
            digest,
            files,
            bytes,
        } => {
            digest != [0; 32]
                && (files != 0 || bytes == 0)
                && valid_source_path(scope.application_label)
        }
    };
    check_text(
        scope.application_label.as_bytes(),
        application_label_limit(scope.action),
    )?;
    if !matches!(scope.action, Action::ApproveProtectedPrograms { .. }) {
        check_text(scope.document_label.as_bytes(), MAX_LABEL_BYTES)?;
    }
    if !valid_action
        || [scope.vault.0, scope.resource.0, scope.profile.0].contains(&[0; 16])
        || scope.verify_for_ms == 0
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn application_label_limit(action: Action) -> usize {
    if matches!(
        action,
        Action::ApproveProtectedPrograms { .. }
            | Action::CopyCollection { .. }
            | Action::RestoreCollection { .. }
            | Action::RestoreProtectedFile { .. }
            | Action::EditProtectedPolicy { .. }
            | Action::StopProtectingFolder { .. }
    ) {
        MAX_SOURCE_BYTES
    } else {
        MAX_LABEL_BYTES
    }
}

// One path followed by one lowercase signer fingerprint per program.
fn valid_program_review(review: &str) -> bool {
    if review.len() > MAX_PROGRAM_REVIEW_BYTES {
        return false;
    }
    let mut rows = review.split('\n');
    while let Some(path) = rows.next() {
        if check_text(path.as_bytes(), MAX_PROGRAM_REVIEW_BYTES).is_err()
            || !rows.next().is_some_and(|signer| {
                signer.len() == 64
                    && signer
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RequestId, SessionId,
        prompt::{self, InitialOffer},
    };

    #[test]
    fn protected_program_offer_round_trips_the_review_and_digest() {
        let review = format!(
            "C:\\Windows\\explorer.exe\n{}\nC:\\Program Files\\Office\\WINWORD.EXE\n{}",
            "ab".repeat(32),
            "cd".repeat(32),
        );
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
                action: Action::ApproveProtectedPrograms {
                    digest: [7; 32],
                    convert: true,
                },
                user_label: "Owner",
                application_label: r"C:\Documents\Accounting",
                document_label: &review,
                verify_for_ms: 1000,
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 16],
            prf_input: [9; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected the protected program review");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);

        for invalid in [
            "C:\\Windows\\explorer.exe",
            "C:\\Windows\\explorer.exe\n00",
            "",
        ] {
            offer.scope.document_label = invalid;
            assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        }
    }

    #[test]
    fn protected_restore_offer_carries_the_exact_file_and_revisions() {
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
                action: Action::RestoreProtectedFile {
                    collection: [7; 16],
                    current: 12,
                    retained: 10,
                },
                user_label: "Owner",
                application_label: r"C:\Documents\Accounting\Report.xlsx",
                document_label: "Protected file",
                verify_for_ms: 1000,
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 16],
            prf_input: [9; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected the protected file restore review");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);
        offer.scope.application_label = "Report.xlsx";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }

    #[test]
    fn collection_save_offer_carries_the_exact_review_summary() {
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
                action: Action::ApproveCollectionSave {
                    collection: [7; 16],
                    base_sequence: 8,
                    summary: CollectionChangeSummary {
                        rewritten: 5,
                        renamed: 3,
                        removed: 2,
                        signature_changes: 1,
                        newly_encrypted: 4,
                    },
                },
                user_label: "Owner",
                application_label: "Approved app",
                document_label: "Fixture workspace",
                verify_for_ms: 1000,
            },
            rp_id: "vault.example.invalid",
            credential: &[9; 16],
            prf_input: [10; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected collection save approval offer");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);
        assert!(decode_offer(&frame[..used - 1]).is_err());
        frame[BINDING_BYTES + 72] = 1;
        assert!(matches!(
            decode_offer(&frame[..used]),
            Err(Error::InvalidScope)
        ));
        offer.scope.action = Action::ApproveCollectionSave {
            collection: [7; 16],
            base_sequence: 8,
            summary: CollectionChangeSummary {
                signature_changes: 1,
                ..Default::default()
            },
        };
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.scope.action = Action::RestoreCollection {
            collection: [7; 16],
            current: 8,
            retained: 6,
        };
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected a collection restore approval offer");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);
        offer.scope.action = Action::RestoreCollection {
            collection: [7; 16],
            current: 8,
            retained: 8,
        };
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
    }

    #[test]
    fn restore_offer_binds_the_retained_version_and_current_base() {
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
                action: Action::Restore {
                    retained: VersionId([7; 16]),
                    current: VersionId([8; 16]),
                },
                user_label: "Owner",
                application_label: "Mexasafe",
                document_label: "report",
                verify_for_ms: 1000,
            },
            rp_id: "vault.example.invalid",
            credential: &[9; 16],
            prf_input: [10; 32],
        };
        let mut frame = [0; MAX_OFFER_BYTES];
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected private restore offer")
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);
        assert!(prompt::decode_offer(&frame[..used]).is_err());
        assert!(decode_offer(&frame[..used - 1]).is_err());
        assert!(decode_offer(&frame[..used + 1]).is_err());
        offer.scope.action = Action::Restore {
            retained: VersionId([7; 16]),
            current: VersionId([7; 16]),
        };
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.scope.action = Action::Delete {
            current: VersionId([7; 16]),
        };
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected private deletion offer");
        };
        assert!(decoded.scope == offer.scope);
        frame[BINDING_BYTES + 48] = 1;
        assert!(matches!(
            decode_offer(&frame[..used]),
            Err(Error::InvalidScope)
        ));
        offer.scope.action = Action::RestoreDeleted {
            retained: VersionId([7; 16]),
            removed: VersionId([7; 16]),
        };
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected deleted-file restore offer");
        };
        assert!(decoded.scope == offer.scope);
        offer.scope.action = Action::ChangeRetention {
            collection: [11; 16],
            previous_minimum: None,
            proposed_minimum: NonZeroU64::new(90),
        };
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected retention approval offer");
        };
        assert!(decoded.scope == offer.scope);
        offer.scope.action = Action::ChangeRetention {
            collection: [11; 16],
            previous_minimum: None,
            proposed_minimum: None,
        };
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.scope.action = Action::ChangeRetention {
            collection: [11; 16],
            previous_minimum: None,
            proposed_minimum: NonZeroU64::new(90),
        };
        offer.scope.action = Action::PurgeHistory {
            collection: [11; 16],
            oldest: 1,
            current: 10,
            retain_from: 5,
            minimum: NonZeroU64::new(6).unwrap(),
        };
        let used = encode_offer(&offer, &mut frame).unwrap();
        let Ok(InitialOffer::DocumentChange(decoded)) =
            prompt::decode_initial_offer(&frame[..used])
        else {
            panic!("expected history purge approval offer");
        };
        assert_eq!(decoded.binding, offer.binding);
        assert!(decoded.scope == offer.scope);
        assert!(decode_offer(&frame[..used - 1]).is_err());
        offer.scope.action = Action::PurgeHistory {
            collection: [11; 16],
            oldest: 1,
            current: 10,
            retain_from: 5,
            minimum: NonZeroU64::new(7).unwrap(),
        };
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidScope));
        offer.scope.action = Action::Delete {
            current: VersionId([7; 16]),
        };
        offer.scope.document_label = "invalid\nlabel";
        assert_eq!(encode_offer(&offer, &mut frame), Err(Error::InvalidField));
    }
}
