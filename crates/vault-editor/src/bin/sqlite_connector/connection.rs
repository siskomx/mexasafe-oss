//! Own the protected endpoint and clear state when live authority ends.

use std::{
    sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    thread,
    time::{Duration, Instant},
};
use vault_protocol::{
    RequestId, ResourceId, SessionId,
    database::{Access, Command, Reply, Request},
    windows::Client,
};
use zeroize::Zeroizing;

use super::form::Action;

const WAIT: Duration = Duration::from_secs(8);
const IDLE_CHECK: Duration = Duration::from_millis(350);

pub enum Event {
    Ready(Scope),
    Loaded {
        revision: u64,
        value: Zeroizing<Vec<u8>>,
    },
    Missing,
    Written(u64),
    Completed,
    Failed(&'static str, bool),
    Closed(&'static str),
}

pub struct Scope {
    pub access: Access,
    pub resource: ResourceId,
    pub label: Zeroizing<String>,
}

pub enum Message {
    Operation(Action),
    Lock,
}

pub fn start() -> std::io::Result<(SyncSender<Message>, Receiver<Event>)> {
    let (send, inbox) = sync_channel(1);
    let (outbox, events) = sync_channel(2);
    thread::Builder::new()
        .name("database-connector-pipe".into())
        .spawn(move || {
            if let Err(reason) = run(&inbox, &outbox) {
                let _ = outbox.send(Event::Closed(reason));
            }
        })?;
    Ok((send, events))
}

fn run(inbox: &Receiver<Message>, outbox: &SyncSender<Event>) -> Result<(), &'static str> {
    let (mut client, session) = Client::connect_from_launch_workspace(deadline())
        .map_err(|_| "Open this connector through Mexasafe.")?;
    let scope = describe(&mut client, session)?;
    let access = scope.access;
    if outbox.send(Event::Ready(scope)).is_err() {
        return Ok(());
    }
    loop {
        let action = match inbox.recv_timeout(IDLE_CHECK) {
            Ok(Message::Operation(action)) => action,
            Ok(Message::Lock) => {
                let result =
                    client.call_database(request(session, Command::Lock)?, deadline(), |reply| {
                        reply == Reply::Locked
                    });
                return Err(match result {
                    Ok(true) => "Database access revoked. Reopen through Mexasafe.",
                    _ => "The connection ended. Lock confirmation was unavailable.",
                });
            }
            Err(RecvTimeoutError::Timeout) => {
                if status(&mut client, session)? != access {
                    return Err("The approved access changed. Open a new session.");
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let (command, writing) = match &action {
            Action::Read(record) => (Command::Read(*record), false),
            Action::Delete {
                record,
                expected_revision,
            } => (
                Command::Delete {
                    record: *record,
                    expected_revision: *expected_revision,
                },
                true,
            ),
            Action::Backup(kind) => (Command::Backup(*kind), true),
            Action::Restore { unix_seconds } => (
                Command::Restore {
                    unix_seconds: *unix_seconds,
                },
                true,
            ),
            Action::Write(write) => (
                Command::Put {
                    record: write.record,
                    expected_revision: write.expected_revision,
                    value: &write.value,
                },
                true,
            ),
        };
        let request = request(session, command)?;
        let maintenance = matches!(command, Command::Backup(_) | Command::Restore { .. });
        let deadline = if maintenance {
            Instant::now() + Duration::from_secs(120)
        } else {
            deadline()
        };
        let result = client.call_database(request, deadline, |reply| match reply {
            Reply::Found { revision, value } if !writing => Ok(Event::Loaded {
                revision,
                value: Zeroizing::new(value.to_vec()),
            }),
            Reply::Missing if !writing => Ok(Event::Missing),
            Reply::Written(revision) if writing && !maintenance => Ok(Event::Written(revision)),
            Reply::Completed if maintenance => Ok(Event::Completed),
            Reply::Denied => Err("The protected database session ended."),
            Reply::Conflict => Ok(Event::Failed(
                "The record has changed. Check its current revision.",
                false,
            )),
            Reply::Capacity => Ok(Event::Failed(
                "The database or session has reached its limit.",
                false,
            )),
            Reply::Unconfirmed if maintenance => Ok(Event::Failed(
                "The backup or recovery outcome is unconfirmed. Review the server before retrying.",
                true,
            )),
            Reply::Unconfirmed if writing => Ok(Event::Failed(
                "The write could not be confirmed. Check the record before retrying.",
                true,
            )),
            Reply::Failed => Ok(Event::Failed("The database operation failed.", false)),
            _ => Err("The service returned an unexpected database response."),
        });
        drop(action);
        let event = result.map_err(|_| {
            if maintenance {
                "The backup or recovery outcome is unconfirmed. Review the server before retrying."
            } else if writing {
                "The write could not be confirmed. Reopen and check the record."
            } else {
                "The protected database connection ended."
            }
        })??;
        if outbox.send(event).is_err() {
            return Ok(());
        }
    }
}

fn describe(client: &mut Client, session: SessionId) -> Result<Scope, &'static str> {
    client
        .call_database(
            request(session, Command::Describe)?,
            deadline(),
            |reply| match reply {
                Reply::Described {
                    access,
                    resource,
                    label,
                } => Ok(Scope {
                    access,
                    resource,
                    label: Zeroizing::new(label.to_owned()),
                }),
                _ => Err("The service did not confirm the database scope."),
            },
        )
        .map_err(|_| "The protected database connection ended.")?
}

fn status(client: &mut Client, session: SessionId) -> Result<Access, &'static str> {
    client
        .call_database(
            request(session, Command::Status)?,
            deadline(),
            |reply| match reply {
                Reply::Active(access) => Ok(access),
                _ => Err("The protected database session ended."),
            },
        )
        .map_err(|_| "The protected database connection ended.")?
}

fn request(session: SessionId, command: Command<'_>) -> Result<Request<'_>, &'static str> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a database request ID.")?;
    Ok(Request {
        id: RequestId(id),
        session,
        command,
    })
}

fn deadline() -> Instant {
    Instant::now() + WAIT
}
