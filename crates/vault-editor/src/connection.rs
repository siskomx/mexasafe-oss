//! The worker owns the service connection and serializes all frames.

use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
};
use std::thread;
use std::time::{Duration, Instant};

use vault_editor::document::Content;
use vault_protocol::{
    Command, ErrorCode, PROTOCOL_VERSION, Request, RequestId, SessionId, Success, VersionId,
    document::{
        self,
        transfer::{Error as TransferError, Transfer},
    },
    windows::Client,
};
use zeroize::Zeroizing;

const CLOSED: &str = "The protected connection ended. Reopen the document through Mexasafe.";
const UNCONFIRMED: &str = "The save could not be confirmed. Reopen to check the latest version.";
pub const LOCKING: &str = "Locking protected session…";
const IPC_WAIT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(350);

pub struct Save {
    pub expected: VersionId,
    pub bytes: Zeroizing<Vec<u8>>,
}

enum Action {
    Save(Save),
    Lock,
}

pub struct Control {
    commands: SyncSender<Action>,
    locking: Arc<AtomicBool>,
}

impl Control {
    pub fn save(&self, save: Save) -> bool {
        !self.is_locking() && self.commands.try_send(Action::Save(save)).is_ok()
    }

    pub fn lock(&self) {
        self.locking.store(true, Ordering::Release);
        // A queued save also wakes the worker, which checks the latch first.
        let _ = self.commands.try_send(Action::Lock);
    }

    pub fn is_locking(&self) -> bool {
        self.locking.load(Ordering::Acquire)
    }
}

pub enum Event {
    Opened {
        name: Zeroizing<String>,
        content: Content,
        version: VersionId,
        editable: bool,
    },
    Saved(VersionId),
    SaveFailed(document::Failure),
    Closed(&'static str),
}

pub fn start() -> std::io::Result<(Control, Receiver<Event>)> {
    let (commands, inbox) = sync_channel(1);
    let (outbox, events) = sync_channel(2);
    let locking = Arc::new(AtomicBool::new(false));
    let requested = Arc::clone(&locking);
    thread::Builder::new()
        .name("service connection".into())
        .spawn(move || {
            if let Err(reason) = run(&inbox, &outbox, &requested) {
                let _ = outbox.send(Event::Closed(reason));
            }
        })?;
    Ok((Control { commands, locking }, events))
}

fn run(
    inbox: &Receiver<Action>,
    outbox: &SyncSender<Event>,
    locking: &AtomicBool,
) -> Result<(), &'static str> {
    let (mut client, session) = Client::connect_from_launch_workspace(deadline())
        .map_err(|_| "The protected connection could not be established.")?;
    let result = run_session(&mut client, session, inbox, outbox, locking);
    if locking.load(Ordering::Acquire) {
        while inbox.try_recv().is_ok() {}
        return Err(lock(&mut client, session));
    }
    result
}

fn run_session(
    client: &mut Client,
    session: SessionId,
    inbox: &Receiver<Action>,
    outbox: &SyncSender<Event>,
    locking: &AtomicBool,
) -> Result<(), &'static str> {
    loop {
        check_lock(locking)?;
        if active(client, session)? {
            break;
        }
        match inbox.recv_timeout(POLL_INTERVAL) {
            Err(RecvTimeoutError::Timeout) => {}
            _ => return Ok(()),
        }
    }

    let opened = open(client, session, locking)?;
    check_lock(locking)?;
    if outbox.send(opened).is_err() {
        return Ok(());
    }

    loop {
        check_lock(locking)?;
        if !active(client, session)? {
            return Err(CLOSED);
        }
        let save = match inbox.recv_timeout(POLL_INTERVAL) {
            Ok(Action::Save(save)) => save,
            Ok(Action::Lock) => return Ok(()),
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let event = save_document(client, session, &save, locking)?;
        drop(save);
        check_lock(locking)?;
        if outbox.send(event).is_err() {
            return Ok(());
        }
    }
}

fn open(
    client: &mut Client,
    session: SessionId,
    locking: &AtomicBool,
) -> Result<Event, &'static str> {
    let mut data = Zeroizing::new(Vec::new());
    let (snapshot, _) = Transfer::new(client, session, deadline)
        .open(
            document::MAX_OPEN_BYTES,
            || check_transfer(locking),
            |snapshot| {
                data.try_reserve_exact(snapshot.length as usize)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                Ok(&mut *data)
            },
        )
        .map_err(|error| match error {
            TransferError::Refused(document::Failure::TooLarge) => {
                "This editor supports files up to 1 MiB."
            }
            TransferError::Local(error) if error.kind() == io::ErrorKind::Interrupted => LOCKING,
            TransferError::Transport(_) => CLOSED,
            _ => "The service could not open this document.",
        })?;
    let content = Content::open(snapshot.version, data)
        .map_err(|_| "This viewer supports files up to 1 MiB.")?;
    Ok(Event::Opened {
        name: snapshot.name,
        content,
        version: snapshot.version,
        editable: snapshot.editable,
    })
}

fn save_document(
    client: &mut Client,
    session: SessionId,
    save: &Save,
    locking: &AtomicBool,
) -> Result<Event, &'static str> {
    check_lock(locking)?;
    if save.bytes.len() > document::MAX_CONTENT_BYTES {
        let saved = Transfer::new(client, session, deadline).save(
            save.expected,
            save.bytes.len() as u32,
            save.bytes.as_slice(),
            || check_transfer(locking),
        );
        return match saved {
            Ok(version) => Ok(Event::Saved(version)),
            Err(TransferError::Refused(document::Failure::AccessDenied)) => Err(CLOSED),
            Err(TransferError::Refused(failure)) => Ok(Event::SaveFailed(failure)),
            Err(TransferError::Local(error)) if error.kind() == io::ErrorKind::Interrupted => {
                Err(LOCKING)
            }
            Err(TransferError::CommitUnconfirmed(None)) => {
                Ok(Event::SaveFailed(document::Failure::SaveOutcomeUnknown))
            }
            Err(TransferError::CommitUnconfirmed(Some(_))) => Err(UNCONFIRMED),
            Err(_) => Err(CLOSED),
        };
    }
    let request = document::Request {
        id: request_id()?,
        session,
        command: document::Command::Save {
            expected: save.expected,
            bytes: &save.bytes,
        },
    };
    check_lock(locking)?;
    client
        .call_document(&request, deadline(), |reply| match reply.outcome {
            Ok(document::Success::Saved { version }) => Ok(Event::Saved(version)),
            Err(document::Failure::AccessDenied) => Err(CLOSED),
            Err(failure) => Ok(Event::SaveFailed(failure)),
            _ => Err(CLOSED),
        })
        .map_err(|_| UNCONFIRMED)?
}

fn check_transfer(locking: &AtomicBool) -> io::Result<()> {
    check_lock(locking).map_err(|_| io::ErrorKind::Interrupted.into())
}

fn check_lock(locking: &AtomicBool) -> Result<(), &'static str> {
    if locking.load(Ordering::Acquire) {
        return Err(LOCKING);
    }
    Ok(())
}

fn lock(client: &mut Client, session: SessionId) -> &'static str {
    let result = request_id().ok().and_then(|id| {
        client
            .call(
                &Request {
                    version: PROTOCOL_VERSION,
                    id,
                    command: Command::Lock { session },
                },
                deadline(),
            )
            .ok()
    });
    if result.is_some_and(|reply| reply.outcome == Ok(Success::RevocationStarted)) {
        "Session locked. Reopen through Mexasafe to request access again."
    } else {
        "The editor cleared the document and ended its connection. Lock confirmation was unavailable."
    }
}

fn active(client: &mut Client, session: SessionId) -> Result<bool, &'static str> {
    let request = Request {
        version: PROTOCOL_VERSION,
        id: request_id()?,
        command: Command::SessionStatus { session },
    };
    let response = client
        .call(&request, deadline())
        .map_err(|_| "The protected connection ended.")?;
    match response.outcome {
        Ok(Success::SessionActive) => Ok(true),
        Ok(Success::AwaitingApproval) => Ok(false),
        Err(ErrorCode::AccessDenied) => Err("The protected session ended."),
        _ => Err("The service could not confirm this session."),
    }
}

fn request_id() -> Result<RequestId, &'static str> {
    let mut correlation = [0; 16];
    getrandom::fill(&mut correlation).map_err(|_| "A service request could not be created.")?;
    Ok(RequestId(correlation))
}

fn deadline() -> Instant {
    Instant::now() + IPC_WAIT
}
