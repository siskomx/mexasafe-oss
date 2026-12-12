//! Recipient admission and delivery for the protected-folder sharing route.

use vault_protocol::sharing::{protected_folder_evidence::MountPins, snapshot::Delivery};

use crate::{
    documents::endpoint::workspace::protected_folder_admission::ProgramAdmission,
    installed_policy::PROTECTED_SHARE_PROFILE, sharing::EndpointPins,
};

pub(super) use crate::documents::endpoint::workspace::windows::winfsp::native::protected_remote::ProtectedRemoteMount as Mount;

use super::{
    APPROVAL_MS, ApprovalIntent, ApprovalRequest, Arc, AuthenticationAttempt, Broker,
    Configuration, Coordinator, Duration, Enrollment, Instant, InteractiveSession, Job,
    LaunchIdentity, Name, Open, PathBuf, Preparation, PreparedWorker, PresenceProfile, PrincipalId,
    Refusal, ResourceId, RevokeReason, Runtime, SESSION_MS, SessionId, SharedHostRoute,
    SharedSnapshotRequest, SharedViewConfiguration, VaultId, VecDeque, WindowsBrokerSigningKey,
    broker, coordinator, io, provider::protected_programs::ProtectedProgramReview, revoke, thread,
};

pub(super) struct Unlock {
    launch: LaunchIdentity,
    pub(super) attempt: AuthenticationAttempt,
    deadline: u64,
    intent: ApprovalIntent,
    route: Arc<SharedHostRoute>,
    configuration: Arc<SharedViewConfiguration>,
    name: Name,
    path: PathBuf,
    pins: MountPins,
    programs: ProgramAdmission,
}

pub(super) fn configured(
    settings: &Configuration,
    principal: PrincipalId,
    vault: VaultId,
    resource: ResourceId,
) -> Option<(
    &Arc<SharedViewConfiguration>,
    &Arc<SharedHostRoute>,
    &PathBuf,
    Enrollment,
)> {
    let configuration = settings.shared_views.as_ref()?;
    configuration.service_image?;
    let scope = (vault, resource);
    configuration.documents.get(&scope)?;
    let path = configuration.mount_paths.get(&scope)?;
    let route = settings.shared_hosts.get(&vault)?;
    let enrollment = *settings.enrollments.get(&(principal, vault))?;
    if route.vault() != vault
        || enrollment.presence != PresenceProfile::ConnectionMonitored
        || settings.protected_programs.is_empty()
    {
        return None;
    }
    Some((configuration, route, path, enrollment))
}

pub(super) fn register(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    request: broker::SharedView,
    login: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    let (configuration, route, path, enrollment) = configured(
        settings,
        login.execution().principal,
        request.vault,
        request.resource,
    )
    .ok_or(Refusal::Denied)?;
    let name = configuration
        .documents
        .get(&(request.vault, request.resource))
        .and_then(|name| Name::new(name.as_str()).ok())
        .ok_or(Refusal::Denied)?;
    let review =
        ProtectedProgramReview::new(settings.protected_programs.clone(), path.clone(), false)
            .ok_or(Refusal::Denied)?;
    let pins = MountPins {
        broker_image: configuration.service_image.ok_or(Refusal::Denied)?,
        mount_policy: review.digest,
    };
    let launch = login
        .for_profile(PROTECTED_SHARE_PROFILE)
        .map_err(|_| Refusal::Unavailable)?;
    let now = authority.now();
    let deadline = now.saturating_add(APPROVAL_MS);
    let intent = ApprovalIntent::for_editor(
        Open {
            id: request.id,
            vault: request.vault,
            resource: request.resource,
            mode: request.mode,
        },
        launch.execution(),
        enrollment.credential,
        enrollment.presence,
        now.saturating_add(SESSION_MS),
    );
    let attempt = authority
        .begin_authentication(deadline, intent.clone())
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    queue.push_back(Job::ProtectedShared(Box::new(Unlock {
        launch,
        attempt,
        deadline,
        intent,
        route: Arc::clone(route),
        configuration: Arc::clone(configuration),
        name,
        path: path.clone(),
        pins,
        programs: ProgramAdmission::new(settings.protected_programs.clone()),
    })));
    Ok(attempt.session)
}

impl Broker {
    pub(super) fn start_protected_share(
        &mut self,
        runtime: &Runtime,
        job: Unlock,
    ) -> io::Result<()> {
        let session = job.attempt.session;
        let identity = job.launch.execution();
        if !self.ready_for_approval(runtime.authority(), session, identity, &job.intent)? {
            return Ok(());
        }
        let authority = runtime.shared_authority();
        let workspace = self.configuration.workspace_parent.clone();
        let task = thread::Builder::new()
            .name("mexasafe-protected-share-approval".to_owned())
            .spawn(move || -> Preparation {
                let interactive = InteractiveSession::observe_operator(&job.launch)?;
                let cancellation = authority
                    .watch_approval(job.attempt, identity)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let configured = &job.configuration.signer;
                let signer = Arc::new(
                    WindowsBrokerSigningKey::open(
                        &configured.owner,
                        configured.slot,
                        &configured.public_key,
                    )
                    .map_err(|_| RevokeReason::VerificationFailed)?,
                );
                let approval = job
                    .configuration
                    .provider
                    .prepare_shared_view(
                        &authority,
                        &job.launch,
                        ApprovalRequest {
                            attempt: job.attempt,
                            deadline: job.deadline,
                            intent: job.intent,
                            cancellation,
                            workspace_name: None,
                            resume_checkpoint: false,
                            protected_initial_prompt: false,
                            interactive: interactive.clone(),
                        },
                        &job.route,
                        job.name,
                        (&signer, Some(EndpointPins::ProtectedFolder(job.pins))),
                    )
                    .map_err(|error| error.revoke_reason())?;
                interactive.require_current()?;
                let (_, client, name) = approval
                    .activate_reader(&authority)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let snapshot = client
                    .stage_shared_snapshot(
                        &authority,
                        SharedSnapshotRequest {
                            session,
                            caller: identity,
                            directory: &workspace,
                            byte_limit: Delivery::PolledCapture.byte_ceiling(),
                            deadline: Instant::now()
                                + Duration::from_millis(broker::INITIAL_DOCUMENT_DELIVERY_MS),
                        },
                    )
                    .map_err(|_| RevokeReason::IsolationFailed)?;
                interactive.require_current()?;
                let mount = Mount::start(
                    authority,
                    job.launch,
                    &job.path,
                    name.as_str(),
                    snapshot,
                    job.programs,
                )
                .map_err(|_| RevokeReason::WorkspaceUnavailable)?;
                Ok(PreparedWorker::ProtectedShared(
                    Box::new(mount),
                    interactive,
                ))
            });
        match task {
            Ok(task) => self.in_flight = Some((session, task)),
            Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
        }
        Ok(())
    }
}
