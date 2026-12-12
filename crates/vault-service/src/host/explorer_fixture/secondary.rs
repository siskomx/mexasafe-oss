use std::sync::Arc;

use vault_core::policy::PrincipalId;
use vault_protocol::{RequestId, SessionId, broker::OpenState};

use super::{edit::Edits, *};

pub(super) const CREDENTIAL: [u8; 16] = [22; 16];
const PRINCIPAL: PrincipalId = PrincipalId([23; 16]);

#[expect(
    clippy::large_enum_variant,
    reason = "the fixture owns one selected secondary client and its setup state"
)]
pub(super) enum Secondary {
    Waiting(CollectionKey),
    Editing {
        authenticator: SoftwareAuthenticator,
        session: SessionId,
        ready: bool,
    },
    Revoked,
}

pub(super) fn grant() -> Grant {
    Grant {
        principal: PRINCIPAL,
        vault: VAULT,
        resources: vec![SECOND_FILE],
        operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
    }
}

impl Secondary {
    pub(super) fn poll(
        &mut self,
        stage: &Path,
        authority: &Arc<Coordinator>,
        first: &LaunchIdentity,
        edits: &mut Edits,
        first_revoked: bool,
    ) -> io::Result<()> {
        match self {
            Self::Waiting(key) => {
                let witness = match fs::read_to_string(stage.join("signal/secondary.pid")) {
                    Ok(value) => value,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(error) => return Err(error),
                };
                let pid = witness.trim().parse().map_err(io_failure)?;
                let launch = LaunchIdentity::interactive_fixture(Some(pid), PRINCIPAL)
                    .map_err(io_failure)?;
                let expected_sid = fs::read_to_string(stage.join("secondary-user.sid"))?;
                if launch.user_sid() != expected_sid.trim()
                    || launch.user_sid() == first.user_sid()
                    || launch.execution().logon == first.execution().logon
                    || launch.execution().windows_session != first.execution().windows_session
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let (authenticator, session) = open(stage, authority, edits, &launch, key)?;
                *self = Self::Editing {
                    authenticator,
                    session,
                    ready: false,
                };
            }
            Self::Editing {
                authenticator,
                session,
                ready,
            } => {
                authenticator.confirm_present(authority);
                if !*ready
                    && authority
                        .observed_open_state(*session)
                        .map_err(io_failure)?
                        == OpenState::Active
                {
                    require_unsaved(authority, *session)?;
                    fs::write(stage.join("secondary-ready"), b"approved")?;
                    *ready = true;
                }
                if first_revoked && stage.join("signal/disconnect-secondary").is_file() {
                    if !stage.join(format!("{SECOND_NAME}.committed")).is_file() {
                        return Err(io::Error::other(
                            "second reader was disconnected before the verified save",
                        ));
                    }
                    authenticator.disconnect(authority);
                    *self = Self::Revoked;
                }
            }
            Self::Revoked => {}
        }
        Ok(())
    }

    pub(super) fn verify_pending_save(&self, authority: &Coordinator) -> io::Result<()> {
        match *self {
            Self::Editing {
                ready: true,
                session,
                ..
            } => require_unsaved(authority, session),
            _ => Err(io::Error::other(
                "second approval was not active at first disconnect",
            )),
        }
    }

    pub(super) fn is_revoked(&self) -> bool {
        matches!(self, Self::Revoked)
    }
}

fn require_unsaved(authority: &Coordinator, session: SessionId) -> io::Result<()> {
    if authority.observed_open_state(session).map_err(io_failure)? != OpenState::Active
        || authority
            .last_open_save(session)
            .map_err(io_failure)?
            .is_some()
    {
        return Err(io::Error::other(
            "second edit was inactive or saved before the first disconnect",
        ));
    }
    Ok(())
}

fn open(
    stage: &Path,
    authority: &Arc<Coordinator>,
    edits: &mut Edits,
    launch: &LaunchIdentity,
    key: &CollectionKey,
) -> io::Result<(SoftwareAuthenticator, SessionId)> {
    let execution = launch.execution();
    let mut authenticator = SoftwareAuthenticator::new(
        RecipientIdentity {
            vault: VAULT,
            principal: PRINCIPAL,
            kind: RecipientKind::Credential,
            record_id: CREDENTIAL,
            key_id: [26; 16],
        },
        "mexasafe.test",
    );
    let prf = [27; 32];
    let mut ledger = Ledger::create(
        &stage.join("explorer-secondary-ledger.sqlite"),
        LedgerKey::from_protected_storage(VAULT, Zeroizing::new([25; 32])),
    )
    .map_err(io_failure)?;
    ledger
        .insert(authenticator.enrollment(prf))
        .map_err(io_failure)?;
    ledger
        .set_resource(
            SECOND_FILE,
            CREDENTIAL,
            catalog::Resource {
                name: Name::new(SECOND_NAME).map_err(io_failure)?,
                directories: Vec::new(),
                collection: COLLECTION,
                envelope: authenticator
                    .recipient_key(prf)
                    .wrap_collection(key)
                    .map_err(io_failure)?,
            },
        )
        .map_err(io_failure)?;
    let attempt = authority
        .begin_folder_metadata_authentication(
            u64::MAX,
            ApprovalIntent {
                execution,
                vault: VAULT,
                resources: vec![SECOND_FILE],
                operations: vec![Operation::BrowseMetadata],
                credential: CREDENTIAL,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: u64::MAX,
            },
        )
        .map_err(io_failure)?;
    authenticator.connect(authority);
    let enrollment = ledger.current(CREDENTIAL).map_err(io_failure)?;
    let request = enrollment.request(attempt.challenge).map_err(io_failure)?;
    let assertion = authenticator
        .assertion(&request)
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let proof = enrollment
        .credential
        .verify(attempt.challenge, enrollment.counter, &request, assertion)
        .map_err(io_failure)?;
    let mut folder = PreparedFolder::verify(
        authority,
        execution,
        FolderBinding {
            session: attempt.session,
            vault: VAULT,
            resources: ledger
                .folder_resources(&[SECOND_FILE], CREDENTIAL, PRINCIPAL)
                .map_err(io_failure)?,
            migrated_path: Some(String::new()),
            navigation_only: false,
            mapped_children: BTreeMap::new(),
            store: Store::open(&stage.join("explorer-fixture.sqlite"), COLLECTION)
                .map_err(io_failure)?,
        },
        &mut ledger,
        proof,
        authenticator.observe(authority, attempt.session),
    )
    .map_err(io_failure)?
    .with_approved_apps(BTreeMap::from([(super::edit::WRITE, Mode::Edit)]))
    .for_explorer(true)
    .activate(authority)
    .map_err(io_failure)?;

    let list = folder::Request {
        id: RequestId([28; 16]),
        session: attempt.session,
        after: None,
        include_navigation: true,
        include_child_request: true,
        include_children: true,
        include_dates: false,
    };
    let mut reply = Vec::new();
    folder
        .dispatch(
            authority,
            execution,
            &list.encode().map_err(io_failure)?,
            |frame| {
                reply.extend_from_slice(frame);
                Ok::<_, io::Error>(())
            },
        )
        .map_err(io_failure)?;
    let page = folder::decode_reply(list, &reply)
        .map_err(io_failure)?
        .map_err(io_failure)?;
    let [entry] = page.files.as_slice() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if entry.resource != SECOND_FILE || entry.name != SECOND_NAME || !page.children.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let presented = folder::selection::Presentation {
        id: RequestId([29; 16]),
        session: list.session,
        snapshot: page.snapshot,
    };
    folder
        .dispatch_presentation(authority, execution, presented, |reply| {
            folder::selection::decode_command_reply(presented.id, reply)
                .map_err(io_failure)?
                .map_err(io_failure)
        })
        .map_err(io_failure)?;
    let request = folder::selection::Request {
        id: RequestId([30; 16]),
        session: list.session,
        snapshot: page.snapshot,
        resource: entry.resource,
        version: entry.version,
        profile: super::edit::WRITE,
        mode: Mode::Edit,
        resume_checkpoint: false,
    };
    let mut session = None;
    folder
        .dispatch_selection(
            authority,
            execution,
            &request.encode_for_approved_folder().map_err(io_failure)?,
            |submission| {
                edits
                    .open(stage, authority, launch, submission)
                    .inspect(|id| session = Some(*id))
            },
            |reply| {
                folder::selection::decode_reply(request, reply)
                    .map_err(io_failure)?
                    .map_err(io_failure)
            },
        )
        .map_err(io_failure)?;
    if ledger.current(CREDENTIAL).map_err(io_failure)?.counter != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((authenticator, session.ok_or(io::ErrorKind::NotFound)?))
}
