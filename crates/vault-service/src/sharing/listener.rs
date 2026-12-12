//! Bounded accept loop for shared-vault TLS connections.

use std::{
    io,
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::{Connection, HostEndpoint};

const MAX_CONNECTIONS: usize = 64;
const ACCEPT_INTERVAL: Duration = Duration::from_millis(20);

/// Owns a listener and its connection workers. Workers receive a compatible
/// TLS connection before account verification or any grant evaluation.
pub struct HostListener {
    control: mpsc::Sender<Control>,
    acceptor: Option<JoinHandle<io::Result<()>>>,
}

enum Control {
    Disconnect,
    Stop,
}

impl HostListener {
    /// The owner supplies the bound socket and TLS identity. The handler must
    /// return on disconnect and independently bound any work outside the socket.
    pub fn start(
        listener: TcpListener,
        endpoint: HostEndpoint,
        capacity: usize,
        handle: impl Fn(Connection) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::start_controlled(listener, endpoint, capacity, move |connection, _| {
            handle(connection)
        })
    }

    pub(crate) fn start_controlled(
        listener: TcpListener,
        endpoint: HostEndpoint,
        capacity: usize,
        handle: impl Fn(Connection, &AtomicBool) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if !(1..=MAX_CONNECTIONS).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid shared host connection capacity",
            ));
        }
        listener.set_nonblocking(true)?;
        let (control, commands) = mpsc::channel();
        let acceptor = thread::Builder::new()
            .name("shared-host-accept".into())
            .spawn(move || {
                let mut workers = Vec::with_capacity(capacity);
                let result = accept_connections(
                    &listener,
                    Arc::new((endpoint, handle)),
                    &commands,
                    &mut workers,
                    capacity,
                );
                drop(listener);
                disconnect(&workers);
                for worker in workers {
                    let _ = worker.task.join();
                }
                result
            })?;
        Ok(Self {
            control,
            acceptor: Some(acceptor),
        })
    }

    pub fn disconnect_clients(&self) -> io::Result<()> {
        self.control
            .send(Control::Disconnect)
            .map_err(|_| listener_stopped())
    }

    pub fn require_running(&self) -> io::Result<()> {
        if self.acceptor.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(listener_stopped());
        }
        Ok(())
    }

    pub fn request_stop(&self) {
        let _ = self.control.send(Control::Stop);
    }

    /// Close active transports immediately and wait only until the service's
    /// stop deadline. A handler blocked in a native call can then unwind.
    pub fn shutdown_by(mut self, deadline: Instant) -> io::Result<()> {
        self.request_stop();
        let task = self.acceptor.take().ok_or_else(listener_stopped)?;
        while !task.is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(remaining.min(ACCEPT_INTERVAL));
        }
        task.join().map_err(|_| listener_stopped())?
    }

    /// Close the listener and all active sockets, then wait for the workers.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        let Some(acceptor) = self.acceptor.take() else {
            return Ok(());
        };
        self.request_stop();
        acceptor.join().map_err(|_| listener_stopped())?
    }
}

impl Drop for HostListener {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

struct Worker {
    socket: TcpStream,
    canceled: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

fn accept_connections(
    listener: &TcpListener,
    server: Arc<(
        HostEndpoint,
        impl Fn(Connection, &AtomicBool) + Send + Sync + 'static,
    )>,
    commands: &mpsc::Receiver<Control>,
    workers: &mut Vec<Worker>,
    capacity: usize,
) -> io::Result<()> {
    loop {
        match commands.try_recv() {
            Ok(Control::Stop) | Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            Ok(Control::Disconnect) => disconnect(workers),
            Err(mpsc::TryRecvError::Empty) => {}
        }
        workers.retain(|worker| !worker.task.is_finished());
        match listener.accept() {
            Ok((connection, _)) => {
                if workers.len() == capacity {
                    continue;
                }
                connection.set_nonblocking(false)?;
                let socket = connection.try_clone()?;
                let server = Arc::clone(&server);
                let canceled = Arc::new(AtomicBool::new(false));
                let worker_cancellation = Arc::clone(&canceled);
                let task = thread::Builder::new()
                    .name("shared-host-connection".into())
                    .spawn(move || {
                        let (endpoint, handle) = &*server;
                        if let Ok(connection) = endpoint.accept(connection) {
                            handle(connection, &worker_cancellation);
                        }
                    })?;
                workers.push(Worker {
                    socket,
                    canceled,
                    task,
                });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                match commands.recv_timeout(ACCEPT_INTERVAL) {
                    Ok(Control::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                    Ok(Control::Disconnect) => disconnect(workers),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn disconnect(workers: &[Worker]) {
    for worker in workers {
        worker.canceled.store(true, Ordering::Release);
        let _ = worker.socket.shutdown(Shutdown::Both);
    }
}

fn listener_stopped() -> io::Error {
    io::Error::other("shared host accept loop stopped")
}
