use crate::{
    documents::folder::SessionFolder,
    ipc::windows::endpoint::broker::{Endpoint, ReplyFrame},
};
use vault_protocol::{
    RequestId, SessionId,
    broker::{self, ApplicationOpen, Command, OpenReceipt, Refusal, Reply, profiles},
    document::Handoff,
};

use super::{edit::Edits, helper::Helper, *};

pub(super) struct Picker {
    endpoint: Endpoint,
    source: Option<OpenReceipt>,
    recipient: Option<OpenReceipt>,
    desktop_open: bool,
}

impl Picker {
    pub(super) fn new(desktop_open: bool) -> io::Result<Self> {
        crate::windows_security::publish_broker_process()?;
        Ok(Self {
            endpoint: Endpoint::create().map_err(io_failure)?,
            source: None,
            recipient: None,
            desktop_open,
        })
    }

    pub(super) fn poll(
        &mut self,
        stage: &Path,
        authority: &std::sync::Arc<Coordinator>,
        owner: &LaunchIdentity,
        edits: &mut Edits,
        folder: &mut SessionFolder,
        helper: &mut Helper,
    ) -> io::Result<()> {
        let root = edits.root_source();
        if !self.desktop_open
            && let Some(root) = root
            && self.source.is_none()
        {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(io_failure)?;
            let source = OpenReceipt {
                request: RequestId(id),
                session: root.target().session,
            };
            fs::write(
                stage.join("picker.source"),
                format!(
                    "{:032x} {:032x}",
                    u128::from_be_bytes(id),
                    u128::from_be_bytes(source.session.0)
                ),
            )?;
            self.source = Some(source);
        }
        let source = &mut self.source;
        let recipient = &mut self.recipient;
        let desktop_open = self.desktop_open;
        let sid = owner.user_sid();
        let execution = owner.execution();
        self.endpoint
            .poll_commands(
                execution.profile,
                |user| (user == sid).then_some(execution.principal),
                |command, caller| {
                    let same_logon = execution.same_sign_in(caller.execution());
                    let find_source = |receipt, source, edits: &Edits| {
                        if !same_logon || source != Some(receipt) {
                            return Err(Refusal::Denied);
                        }
                        let root = edits.root_source().ok_or(Refusal::Denied)?;
                        let target = root.target();
                        let root_caller = root.launch_identity().execution();
                        let (version, _) = authority
                            .delivered_workspace_document(root_caller, target)
                            .map_err(|_| Refusal::Denied)?;
                        Ok((root_caller, target, version))
                    };
                    match command {
                        Command::ApplicationOpen(request) => {
                            let outcome = if desktop_open && same_logon && source.is_none() {
                                open_desktop_source(stage, authority, owner, edits, folder, request)
                            } else {
                                Err(Refusal::Denied)
                            };
                            if let Ok(session) = outcome {
                                *source = Some(OpenReceipt {
                                    request: request.open.id,
                                    session,
                                });
                            }
                            ReplyFrame::Standard(broker::encode_application_open_reply(Reply {
                                id: request.open.id,
                                outcome,
                            }))
                        }
                        Command::ObserveOpen { id, receipt } => {
                            let outcome = if same_logon
                                && (*source == Some(receipt) || *recipient == Some(receipt))
                            {
                                authority
                                    .observed_launcher_open(receipt.session)
                                    .map_err(|_| Refusal::Unavailable)
                            } else {
                                Err(Refusal::Denied)
                            };
                            ReplyFrame::OpenObservation(broker::encode_open_observation(
                                id, outcome,
                            ))
                        }
                        Command::WorkspaceHandoffProfiles(request) => {
                            let outcome = find_source(request.source, *source, edits).and_then(
                                |(caller, target, version)| {
                                    if request
                                        .version
                                        .is_some_and(|requested| requested != version)
                                    {
                                        return Err(Refusal::Denied);
                                    }
                                    authority
                                        .authorize_handoff_request(
                                            caller,
                                            target,
                                            Handoff {
                                                recipient: super::helper::PROFILE,
                                                mode: Mode::Edit,
                                                version,
                                            },
                                        )
                                        .map_err(|_| Refusal::Denied)?;
                                    let entries = if request.after.is_none() {
                                        vec![profiles::Entry {
                                            profile: super::helper::PROFILE,
                                            label: "Approved helper fixture".into(),
                                            edit_granted: true,
                                            checkpoint_resume: false,
                                        }]
                                    } else {
                                        Vec::new()
                                    };
                                    Ok(profiles::WorkspaceHandoffPage {
                                        version,
                                        apps: profiles::Page {
                                            entries,
                                            more: false,
                                        },
                                    })
                                },
                            );
                            ReplyFrame::HandoffProfiles(Box::new(
                                profiles::encode_workspace_handoff_reply(request.id, outcome),
                            ))
                        }
                        Command::WorkspaceHandoff(request) => {
                            let outcome = find_source(request.source, *source, edits).and_then(
                                |(_, _, version)| {
                                    if version != request.version {
                                        return Err(Refusal::Denied);
                                    }
                                    helper
                                        .queue(
                                            authority,
                                            edits,
                                            Handoff {
                                                recipient: request.recipient,
                                                mode: request.mode,
                                                version,
                                            },
                                        )
                                        .map_err(|_| Refusal::Denied)
                                },
                            );
                            if let Ok(session) = outcome {
                                *recipient = Some(OpenReceipt {
                                    request: request.id,
                                    session,
                                });
                            }
                            ReplyFrame::Standard(broker::encode_workspace_handoff_reply(Reply {
                                id: request.id,
                                outcome,
                            }))
                        }
                        _ => ReplyFrame::Standard(broker::encode_reply(Reply {
                            id: RequestId([0; 16]),
                            outcome: Err(Refusal::Denied),
                        })),
                    }
                },
            )
            .map_err(io_failure)
    }
}

fn open_desktop_source(
    stage: &Path,
    authority: &std::sync::Arc<Coordinator>,
    owner: &LaunchIdentity,
    edits: &mut Edits,
    worker: &mut SessionFolder,
    request: ApplicationOpen,
) -> Result<SessionId, Refusal> {
    if request.open.vault != VAULT
        || request.open.resource != ROOT_FILE
        || request.profile != Some(super::edit::WRITE)
        || request.open.mode != Mode::Edit
        || request.resume_checkpoint
    {
        return Err(Refusal::Denied);
    }
    let execution = owner.execution();
    let list = folder::Request {
        id: request.open.id,
        session: worker.session(),
        after: None,
        include_navigation: false,
        include_child_request: false,
        include_children: false,
        include_dates: false,
    };
    let mut reply = Vec::new();
    worker
        .dispatch(
            authority,
            execution,
            &list.encode().map_err(|_| Refusal::Unavailable)?,
            |frame| {
                reply.extend_from_slice(frame);
                Ok::<_, io::Error>(())
            },
        )
        .map_err(|_| Refusal::Unavailable)?;
    let view = folder::decode_reply(list, &reply)
        .map_err(|_| Refusal::Unavailable)?
        .map_err(|_| Refusal::Denied)?;
    let entry = view
        .files
        .iter()
        .find(|file| file.resource == ROOT_FILE)
        .ok_or(Refusal::Denied)?;
    let selection = folder::selection::Request {
        id: list.id,
        session: list.session,
        snapshot: view.snapshot,
        resource: entry.resource,
        version: entry.version,
        profile: super::edit::WRITE,
        mode: Mode::Edit,
        resume_checkpoint: false,
    };
    let mut queued = None;
    worker
        .dispatch_selection(
            authority,
            execution,
            &selection
                .encode_for_approved_folder()
                .map_err(|_| Refusal::Unavailable)?,
            |submission| {
                edits
                    .open(stage, authority, owner, submission)
                    .inspect(|session| queued = Some(*session))
            },
            |reply| {
                folder::selection::decode_reply(selection, reply)
                    .map_err(io_failure)?
                    .map_err(io_failure)
            },
        )
        .map_err(|_| Refusal::Denied)?;
    queued.ok_or(Refusal::Denied)
}
