//! A reusable local message endpoint for authenticated broker requests.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle},
    time::{Duration, Instant},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{
    ErrorCode, ProfileId, Response, SessionId,
    broker::{self, Command, Open, Refusal, Reply},
    wire,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED},
    System::Pipes::{DisconnectNamedPipe, GetNamedPipeClientProcessId},
};
use zeroize::Zeroizing;

use crate::ipc::windows::{LaunchIdentity, service_user_sid};

use super::{Descriptor, Error, PIPE_CLIENT_ACCESS, Pipe};

const CLIENT_WINDOW: Duration = Duration::from_secs(2);
/// The window while every connection is taken, so that clients which hold them
/// without a message make room for one that has something to say.
const CROWDED_WINDOW: Duration = Duration::from_millis(100);
const CONNECTIONS: u32 = 8;
/// One process cannot take every connection.
const PROCESS_CONNECTIONS: usize = 4;

pub(crate) enum ReplyFrame {
    Standard([u8; broker::RESPONSE_BYTES]),
    Status([u8; wire::RESPONSE_BYTES]),
    OpenObservation([u8; broker::OPEN_OBSERVATION_BYTES]),
    Activity([u8; broker::activity::REPLY_BYTES]),
    AppReview(Box<[u8; broker::app_review::REPLY_BYTES]>),
    DomainReview(Box<[u8; broker::domain_review::REPLY_BYTES]>),
    ManagedReview(Box<[u8; broker::managed_review::REPLY_BYTES]>),
    PolicyRevision([u8; broker::domain_review::REVISION_REPLY_BYTES]),
    Inventory([u8; broker::inventory::REPLY_BYTES]),
    Resources(Box<[u8; broker::resources::REPLY_BYTES]>),
    Catalog(Box<[u8; broker::catalog::REPLY_BYTES]>),
    SharedBrowse(Box<[u8; broker::shared_browse::REPLY_BYTES]>),
    Profiles(Box<[u8; broker::profiles::REPLY_BYTES]>),
    HandoffProfiles(Box<[u8; broker::profiles::HANDOFF_REPLY_BYTES]>),
    InventoryReport(Box<[u8; broker::inventory::REPORT_REPLY_BYTES]>),
    HistoryContents(Box<[u8; broker::protected_history::CONTENT_BYTES]>),
    ProtectedHistory(Box<[u8; broker::protected_history::MAX_REPLY_BYTES]>),
    ProtectedPolicy(Box<[u8; broker::protected_policy::REPLY_BYTES]>),
    ProtectedSession([u8; broker::protected_session::REPLY_BYTES]),
    BackupDestination(Box<[u8; broker::protected_backup::DESTINATION_REPLY_BYTES]>),
}

impl ReplyFrame {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Standard(bytes) => bytes,
            Self::Status(bytes) => bytes,
            Self::OpenObservation(bytes) => bytes,
            Self::Activity(bytes) => bytes,
            Self::AppReview(bytes) => bytes.as_slice(),
            Self::DomainReview(bytes) => bytes.as_slice(),
            Self::ManagedReview(bytes) => bytes.as_slice(),
            Self::PolicyRevision(bytes) => bytes,
            Self::Inventory(bytes) => bytes,
            Self::Resources(bytes) => bytes.as_slice(),
            Self::Catalog(bytes) => bytes.as_slice(),
            Self::SharedBrowse(bytes) => bytes.as_slice(),
            Self::Profiles(bytes) => bytes.as_slice(),
            Self::HandoffProfiles(bytes) => bytes.as_slice(),
            Self::InventoryReport(bytes) => bytes.as_slice(),
            Self::HistoryContents(bytes) => bytes.as_slice(),
            Self::ProtectedHistory(bytes) => bytes.as_slice(),
            Self::ProtectedPolicy(bytes) => bytes.as_slice(),
            Self::ProtectedSession(bytes) => bytes,
            Self::BackupDestination(bytes) => bytes.as_slice(),
        }
    }
}

enum State {
    Listening,
    Receiving,
    Writing { reply: ReplyFrame },
    Sent,
}

struct Connection {
    pipe: Pipe,
    state: State,
    /// When the client connected, then when its message arrived.
    since: Instant,
    process: u32,
}

pub struct Endpoint {
    connections: Vec<Connection>,
}

impl Endpoint {
    pub fn create() -> Result<Self, Error> {
        let owner = service_user_sid()
            .map_err(|error| Error::Dispatch(super::DispatchError::Peer(error)))?;
        let descriptor = Descriptor::parse(&format!(
            "O:{owner}D:P(A;;GA;;;{owner})(A;;{PIPE_CLIENT_ACCESS:#010x};;;IU)S:(ML;;NW;;;ME)"
        ))
        .map_err(Error::Io)?;
        let connections = (0..CONNECTIONS)
            .map(|index| {
                Ok(Connection {
                    pipe: Pipe::create_instance(
                        broker::PIPE_NAME,
                        &descriptor,
                        broker::MAX_REQUEST_BYTES as u32,
                        CONNECTIONS,
                        index == 0,
                    )?,
                    state: State::Listening,
                    since: Instant::now(),
                    process: 0,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self { connections })
    }

    /// Process at most one message. Resolve the user via protected service
    /// policy and only register/queue a pending approval in the callback.
    /// Launching a process or waiting for a prompt must run separately.
    pub fn poll(
        &mut self,
        profile: ProfileId,
        resolve: impl FnOnce(&str) -> Option<PrincipalId>,
        register: impl FnOnce(Open, LaunchIdentity) -> Result<SessionId, Refusal>,
    ) -> Result<(), Error> {
        self.poll_commands(profile, resolve, |command, launch| match command {
            Command::Open(open) => ReplyFrame::Standard(broker::encode_reply(Reply {
                id: open.id,
                outcome: register(open, launch),
            })),
            command => denied(command),
        })
    }

    pub(crate) fn poll_commands(
        &mut self,
        profile: ProfileId,
        resolve: impl FnOnce(&str) -> Option<PrincipalId>,
        register: impl FnOnce(Command<'_>, LaunchIdentity) -> ReplyFrame,
    ) -> Result<(), Error> {
        let crowded = self
            .connections
            .iter()
            .all(|connection| !matches!(connection.state, State::Listening));
        let window = if crowded {
            CROWDED_WINDOW
        } else {
            CLIENT_WINDOW
        };
        let mut handler = Some((resolve, register));
        for index in 0..self.connections.len() {
            if let Err(error) = self.connections[index].poll(window, profile, &mut handler) {
                match error {
                    Error::OversizedFrame | Error::EmptyFrame | Error::PartialResponse => {
                        self.connections[index].disconnect()?
                    }
                    Error::Io(ref error) if peer_gone(error) => {
                        self.connections[index].disconnect()?
                    }
                    _ => return Err(error),
                }
            }
            // A process with too many connections loses its oldest one.
            let process = self.connections[index].process;
            let same = || {
                (0..self.connections.len())
                    .filter(|&other| process != 0 && self.connections[other].process == process)
            };
            if same().count() > PROCESS_CONNECTIONS
                && let Some(oldest) = same().min_by_key(|&other| self.connections[other].since)
            {
                self.connections[oldest].disconnect()?;
            }
        }
        // Whoever was just served waits behind the others next time.
        if handler.is_none() {
            self.connections.rotate_left(1);
        }
        Ok(())
    }
}

impl Connection {
    /// Advance one step. `handler` is taken by the one message of this round.
    fn poll<R, F>(
        &mut self,
        window: Duration,
        profile: ProfileId,
        handler: &mut Option<(R, F)>,
    ) -> Result<(), Error>
    where
        R: FnOnce(&str) -> Option<PrincipalId>,
        F: FnOnce(Command<'_>, LaunchIdentity) -> ReplyFrame,
    {
        let now = Instant::now();
        let expired = now.duration_since(self.since) >= window;
        match self.state {
            State::Listening => {
                if self.pipe.try_connect()? {
                    let mut process = 0;
                    // SAFETY: the connected pipe is live and the output is a local.
                    unsafe {
                        GetNamedPipeClientProcessId(self.pipe.handle.as_raw_handle(), &mut process)
                    };
                    self.process = process;
                    self.since = now;
                    self.state = State::Receiving;
                }
            }
            // A message that is already here is read even after the window.
            State::Receiving => {
                if handler.is_none() {
                    return Ok(());
                }
                let mut request = Zeroizing::new([0; broker::MAX_REQUEST_BYTES]);
                let Some(length) = self.pipe.try_read(&mut request[..])? else {
                    return if expired { self.disconnect() } else { Ok(()) };
                };
                let Ok(command) = broker::decode_command(&request[..length]) else {
                    return self.disconnect();
                };
                let Some((resolve, register)) = handler.take() else {
                    return Ok(());
                };
                let reply = match LaunchIdentity::capture_received(
                    self.pipe.handle.as_handle(),
                    profile,
                    resolve,
                ) {
                    Ok(launch) => register(command, launch),
                    Err(_) => denied(command),
                };
                // Handling can take a while, so the window starts after it.
                self.since = Instant::now();
                self.state = State::Writing { reply };
            }
            _ if expired => self.disconnect()?,
            State::Writing { ref reply } => {
                if self.pipe.try_write(reply.bytes())? {
                    // DisconnectNamedPipe would discard an unread reply. Let
                    // the client close, with a deadline for abandoned replies.
                    self.state = State::Sent;
                }
            }
            State::Sent => {
                let mut discarded = Zeroizing::new([0; broker::MAX_REQUEST_BYTES]);
                if self.pipe.try_read(&mut discarded[..])?.is_some() {
                    self.disconnect()?;
                }
            }
        }
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), Error> {
        // SAFETY: this is the retained, exclusive server endpoint handle.
        if unsafe { DisconnectNamedPipe(self.pipe.handle.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Err(Error::Io(error));
            }
        }
        self.pipe.connected = false;
        self.process = 0;
        self.state = State::Listening;
        Ok(())
    }
}

pub(crate) fn denied(command: Command<'_>) -> ReplyFrame {
    let reply = match command {
        Command::AppReview { id, .. } => {
            return ReplyFrame::AppReview(Box::new(broker::app_review::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::Status(id) => {
            return ReplyFrame::Status(wire::encode_response(Response {
                id,
                outcome: Err(ErrorCode::AccessDenied),
            }));
        }
        Command::Open(open) => broker::encode_reply(Reply {
            id: open.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::SharedView(request) => broker::encode_shared_view_reply(Reply {
            id: request.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::ProtectedHosting { id, .. } => {
            broker::protected_hosting::encode_reply(id, Err(Refusal::Denied))
        }
        Command::ProtectedShareSource { id, .. } => {
            broker::protected_hosting::encode_source_reply(id, Err(Refusal::Denied))
        }
        Command::HostedConnections { id, .. } => {
            broker::share_recipients::encode_connections(id, Err(Refusal::Denied))
        }
        Command::HostSnapshot(open) => broker::encode_host_snapshot_reply(Reply {
            id: open.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::HostSnapshotControl { open, .. } => {
            broker::encode_open_status_reply(open.id, Err(Refusal::Denied))
        }
        Command::ApplicationOpen(request) => broker::encode_application_open_reply(Reply {
            id: request.open.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::WorkspaceHandoffProfiles(request) => {
            return ReplyFrame::HandoffProfiles(Box::new(
                broker::profiles::encode_workspace_handoff_reply(request.id, Err(Refusal::Denied)),
            ));
        }
        Command::WorkspaceHandoff(request) => broker::encode_workspace_handoff_reply(Reply {
            id: request.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::MetadataOpen(request) => broker::encode_metadata_open_reply(Reply {
            id: request.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::FolderOpen(request) | Command::ExplorerFolderOpen(request) => {
            broker::encode_folder_open_reply(Reply {
                id: request.id,
                outcome: Err(Refusal::Denied),
            })
        }
        Command::MigratedFolderOpen(request)
        | Command::ExplorerMigratedFolderOpen(request)
        | Command::UnlockProtectedFolder(request)
        | Command::ScopedExplorerMigratedFolderOpen(request) => {
            broker::encode_migrated_folder_open_reply(Reply {
                id: request.id,
                outcome: Err(Refusal::Denied),
            })
        }
        Command::BackupDestination { id, .. } => {
            return ReplyFrame::BackupDestination(Box::new(
                broker::protected_backup::encode_destination_reply(id, Err(Refusal::Denied)),
            ));
        }
        Command::ProtectedSession { id, .. } => {
            return ReplyFrame::ProtectedSession(broker::protected_session::encode_reply(
                id,
                Err(Refusal::Denied),
            ));
        }
        Command::StopProtectingFolder { id, .. } => {
            broker::protected_release::encode_reply(id, Err(Refusal::Denied))
        }
        Command::BackUpProtectedVault { id, .. } => {
            broker::restore::encode_reply(id, Err(Refusal::Denied))
        }
        Command::Activity { id, .. } | Command::AuditDelivery { id, .. } => {
            return ReplyFrame::Activity(broker::activity::encode_reply(id, Err(Refusal::Denied)));
        }
        Command::DomainReview { id, request } => {
            return ReplyFrame::DomainReview(Box::new(
                request.encode_reply(id, Err(Refusal::Denied)),
            ));
        }
        Command::ManagedReview { id, request } => {
            return ReplyFrame::ManagedReview(request.encode_reply(id, Err(Refusal::Denied)));
        }
        Command::PolicyRevision { id, vault } => {
            return ReplyFrame::PolicyRevision(broker::domain_review::encode_revision_reply(
                id,
                vault,
                Err(Refusal::Denied),
            ));
        }
        Command::LockSignIn(id) => broker::encode_lock_sign_in_reply(id, Err(Refusal::Denied)),
        Command::LockOpen { id, .. } => broker::encode_lock_open_reply(id, Err(Refusal::Denied)),
        Command::MigratedFolderCheck(request) => {
            broker::encode_migrated_folder_check_reply(request.id, Err(Refusal::Denied))
        }
        Command::ProtectedHistory { id, request } => {
            use broker::protected_history::Action;
            if matches!(request.action, Action::Browse { .. }) {
                return ReplyFrame::HistoryContents(broker::protected_history::encode_contents(
                    id,
                    Err(Refusal::Denied),
                ));
            }
            if matches!(request.action, Action::List { .. }) {
                return ReplyFrame::ProtectedHistory(Box::new(
                    broker::protected_history::encode_page(id, Err(Refusal::Denied)),
                ));
            }
            broker::restore::encode_reply(id, Err(Refusal::Denied))
        }
        Command::OpenLastSave { id, .. } => {
            broker::encode_open_last_save_reply(id, Err(Refusal::Denied))
        }
        Command::ObserveOpen { id, .. } => {
            return ReplyFrame::OpenObservation(broker::encode_open_observation(
                id,
                Err(Refusal::Denied),
            ));
        }
        Command::OpenStatus { id, .. } => {
            broker::encode_open_status_reply(id, Err(Refusal::Denied))
        }
        Command::CancelOpen { id, .. } => {
            broker::encode_cancel_open_reply(id, Err(Refusal::Denied))
        }
        Command::LocalVaults { id, .. } => {
            return ReplyFrame::Catalog(Box::new(broker::catalog::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::ShareRecipients { id, .. } => {
            return ReplyFrame::Catalog(Box::new(broker::share_recipients::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::SetupCollections { id, request } => {
            return ReplyFrame::Catalog(Box::new(
                request.kind.encode_reply(id, Err(Refusal::Denied)),
            ));
        }
        Command::ProtectedPolicy { id, .. } => {
            return ReplyFrame::ProtectedPolicy(Box::new(broker::protected_policy::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::ProtectedPolicyEdit { id, .. } => {
            broker::restore::encode_reply(id, Err(Refusal::Denied))
        }
        Command::Resources { id, .. } => {
            return ReplyFrame::Resources(Box::new(broker::resources::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::MetadataResources { id, .. } => {
            return ReplyFrame::Resources(Box::new(broker::resources::encode_metadata_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::DatabaseResources { id, .. } => {
            return ReplyFrame::Resources(Box::new(broker::resources::encode_database_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::Profiles { id, .. } => {
            return ReplyFrame::Profiles(Box::new(broker::profiles::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::MetadataProfiles { id, .. } => {
            return ReplyFrame::Profiles(Box::new(broker::profiles::encode_metadata_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::SharedProfiles { id, .. } => {
            return ReplyFrame::Profiles(Box::new(broker::profiles::encode_shared_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::SharedBrowse { id, .. } => {
            return ReplyFrame::SharedBrowse(Box::new(broker::shared_browse::encode_reply(
                id,
                Err(Refusal::Denied),
            )));
        }
        Command::DatabaseOpen(open) => broker::encode_database_open_reply(Reply {
            id: open.id,
            outcome: Err(Refusal::Denied),
        }),
        Command::Association { id, .. } => {
            broker::encode_association_reply(id, Err(Refusal::Denied))
        }
        Command::Enrollment { id, .. } => {
            broker::enrollment::encode_reply(id, Err(Refusal::Denied))
        }
        Command::Share { id, .. } => broker::share::encode_reply(id, Err(Refusal::Denied)),
        Command::Recovery { id, .. } => broker::recovery::encode_reply(id, Err(Refusal::Denied)),
        Command::Export { id, .. } => broker::export::encode_reply(id, Err(Refusal::Denied)),
        Command::FileCopy { id, .. } => broker::file_copy::encode_reply(id, Err(Refusal::Denied)),
        Command::Restore { id, .. } => broker::restore::encode_reply(id, Err(Refusal::Denied)),
        Command::Delete { id, .. } => broker::delete::encode_reply(id, Err(Refusal::Denied)),
        Command::Import { id, .. }
        | Command::Migration { id, .. }
        | Command::SqliteSetup { id, .. }
        | Command::PostgresSetup { id, .. }
        | Command::SqlServerSetup { id, .. }
        | Command::DedicatedRootSetup { id, .. } => {
            broker::import::encode_reply(id, Err(Refusal::Denied))
        }
        Command::Inventory { id, .. } => {
            return ReplyFrame::Inventory(broker::inventory::encode_reply(
                id,
                Err(Refusal::Denied),
            ));
        }
        Command::InventoryReport { id, command } => {
            return ReplyFrame::InventoryReport(Box::new(broker::inventory::encode_report_reply(
                id,
                command,
                Err(Refusal::Denied),
            )));
        }
    };
    ReplyFrame::Standard(reply)
}

fn peer_gone(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED].contains(&(code as u32))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, Coordinator},
        sessions::PresenceProfile,
    };
    use std::{
        os::windows::io::{FromRawHandle, OwnedHandle},
        sync::atomic::{AtomicBool, Ordering},
        thread,
    };
    use vault_core::policy::Grant;
    use vault_protocol::{Operation, RequestId, ResourceId, VaultId, windows::request_broker_open};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    #[test]
    fn explorer_migrated_folder_denial_uses_the_migrated_receipt() {
        let request = broker::MigratedFolderOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            collection: [3; 16],
            profile: None,
            anchor: None,
        };
        for command in [
            Command::ExplorerMigratedFolderOpen(request),
            Command::ScopedExplorerMigratedFolderOpen(request),
            Command::UnlockProtectedFolder(request),
        ] {
            let reply = denied(command);
            assert_eq!(
                broker::decode_migrated_folder_open_reply(request.id, reply.bytes()),
                Ok(Reply {
                    id: request.id,
                    outcome: Err(Refusal::Denied),
                })
            );
        }
    }

    #[test]
    fn denied_history_and_restore_replies_use_the_expected_frame() {
        use broker::protected_history::{self, Action};
        use vault_protocol::SessionId;

        let id = RequestId([1; 16]);
        let mount = broker::OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let path = "Report.xlsx";
        let action = Action::List { path, before: None };
        let reply = denied(Command::ProtectedHistory {
            id,
            request: protected_history::Request { mount, action },
        });
        assert_eq!(
            protected_history::decode_page(id, reply.bytes()),
            Ok(Err(Refusal::Denied))
        );
        for action in [
            Action::Restore {
                path,
                current: 12,
                retained: 9,
            },
            Action::Status(RequestId([4; 16])),
        ] {
            let reply = denied(Command::ProtectedHistory {
                id,
                request: protected_history::Request { mount, action },
            });
            assert_eq!(
                protected_history::decode_restore_reply(id, action, reply.bytes()),
                Ok(Err(Refusal::Denied))
            );
        }
    }

    #[test]
    #[ignore = "requires an interactive standard user on Windows and an unused broker pipe"]
    fn broker_reuses_its_pipe_and_returns_pending_approval() {
        let mut endpoint = Endpoint::create().unwrap();
        let principal = PrincipalId([1; 16]);
        let profile = ProfileId([2; 16]);
        let vault = VaultId([3; 16]);
        let resource = ResourceId([4; 16]);
        let authority = Coordinator::new(
            [5; 8],
            4,
            vec![Grant {
                principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let stop_at = Instant::now() + Duration::from_secs(5);
                while Instant::now() < stop_at && !stop.load(Ordering::Relaxed) {
                    endpoint
                        .poll(
                            profile,
                            |_| Some(principal),
                            |open, launch| {
                                let now = authority.now();
                                authority
                                    .begin_authentication(
                                        now + 10_000,
                                        ApprovalIntent::for_editor(
                                            open,
                                            launch.execution(),
                                            [6; 16],
                                            PresenceProfile::ConnectionMonitored,
                                            now + 10_000,
                                        ),
                                    )
                                    .map(|attempt| attempt.session)
                                    .map_err(|_| Refusal::Denied)
                            },
                        )
                        .unwrap();
                    thread::sleep(Duration::from_millis(2));
                }
            });
            // Clients that connect and say nothing do not keep others out.
            let _silent: Vec<_> = (0..PROCESS_CONNECTIONS)
                .map(|_| {
                    use std::os::windows::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .access_mode(PIPE_CLIENT_ACCESS)
                        .open(broker::PIPE_NAME)
                        .unwrap()
                })
                .collect();
            for (index, mode) in [broker::Mode::Edit, broker::Mode::View]
                .into_iter()
                .enumerate()
            {
                // SAFETY: this requests a separate owned handle to the
                // test process, which hosts the loopback server.
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        GetCurrentProcessId(),
                    )
                };
                assert!(!raw.is_null());
                // SAFETY: the successful open transferred ownership.
                let trusted_service = unsafe { OwnedHandle::from_raw_handle(raw) };
                let id = RequestId([index as u8; 16]);
                let reply = request_broker_open(
                    Open {
                        id,
                        vault,
                        resource,
                        mode,
                    },
                    trusted_service,
                    Instant::now() + Duration::from_secs(4),
                )
                .unwrap();
                assert_eq!(reply.id, id);
                if index == 0 {
                    assert_eq!(reply.outcome, Err(Refusal::Denied));
                } else {
                    assert!(reply.outcome.is_ok());
                }
            }
            stop.store(true, Ordering::Relaxed);
            worker.join().unwrap();
        });
    }
}
