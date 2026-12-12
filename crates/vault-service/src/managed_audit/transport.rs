//! Transfer one sealed batch to a separately pinned TLS receiver.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use p256::elliptic_curve::subtle::ConstantTimeEq;
use sha2::{Digest, Sha256};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use super::{Error, MAX_MANAGED_BATCH_BYTES, Receiver};
use crate::{
    auth::ledger::{self, Ledger},
    sharing::{ConnectError, Connection, HostEndpoint, HostListener, HostTrust},
};

const DEADLINE: Duration = Duration::from_secs(15);
const UPLOAD: [u8; 8] = *b"MXUPAUD1";
const STORED: [u8; 8] = *b"MXOKAUD1";
const ADMITTED: [u8; 8] = *b"MXRDAUD1";
const HEADER_BYTES: usize = 8 + 16 + 32 + 32 + 4;
const REPLY_BYTES: usize = 8 + 32;

#[derive(Debug)]
pub enum TransferError {
    Connect(ConnectError),
    Io(io::Error),
    Archive(Error),
    Journal(ledger::Error),
    Refused,
    Unconfirmed,
}

/// The credential is scoped to the vault by independently administered
/// receiver policy. The certificate is verified before credentials are sent.
pub struct Destination {
    address: SocketAddr,
    trust: HostTrust,
    binding: [u8; 32],
    token: Zeroizing<[u8; 32]>,
}

impl Destination {
    pub fn new(
        address: SocketAddr,
        name: String,
        ca: &[u8],
        leaf: [u8; 32],
        token: Zeroizing<[u8; 32]>,
    ) -> Result<Self, TransferError> {
        if token.as_slice() == [0; 32] {
            return Err(TransferError::Refused);
        }
        let mut binding = Sha256::new();
        binding.update(b"Mexasafe managed audit receiver 1");
        binding.update(leaf);
        binding.update(name.as_bytes());
        Ok(Self {
            address,
            trust: HostTrust::new(name, ca, leaf).map_err(TransferError::Connect)?,
            binding: binding.finalize().into(),
            token,
        })
    }

    pub fn deliver_pending(&self, ledger: &Ledger) -> Result<bool, TransferError> {
        self.deliver(ledger, |trust, address| trust.connect(address), || true)
    }

    #[cfg(windows)]
    pub(crate) fn deliver_interruptible(
        &self,
        ledger: &Ledger,
        stop: &StopDelivery,
    ) -> Result<bool, TransferError> {
        let result = self.deliver(
            ledger,
            |trust, address| {
                trust.connect_with_socket(address, Duration::from_secs(2), |socket| {
                    stop.watch(socket)
                })
            },
            || !stop.stopped(),
        );
        stop.clear();
        result
    }

    fn deliver(
        &self,
        ledger: &Ledger,
        connect: impl FnOnce(&HostTrust, SocketAddr) -> Result<Connection, ConnectError>,
        active: impl Fn() -> bool,
    ) -> Result<bool, TransferError> {
        if !active() {
            return Err(TransferError::Refused);
        }
        let vault = ledger.audit_vault();
        let Some(pending) = ledger
            .prepare_managed_audit(self.binding)
            .map_err(TransferError::Journal)?
        else {
            return Ok(false);
        };
        if !active() {
            return Err(TransferError::Refused);
        }
        let mut connection = connect(&self.trust, self.address).map_err(TransferError::Connect)?;
        connection.set_absolute_deadline(Instant::now() + DEADLINE);
        let length = u32::try_from(pending.body.len())
            .ok()
            .filter(|&length| (1..=MAX_MANAGED_BATCH_BYTES as u32).contains(&length))
            .ok_or(TransferError::Refused)?;
        let mut header = Zeroizing::new([0; HEADER_BYTES]);
        header[..8].copy_from_slice(&UPLOAD);
        header[8..24].copy_from_slice(&vault.0);
        header[24..56].copy_from_slice(self.token.as_slice());
        header[56..88].copy_from_slice(&pending.receipt.sha256);
        header[88..].copy_from_slice(&length.to_le_bytes());
        connection
            .write_all(header.as_slice())
            .and_then(|()| connection.flush())
            .map_err(TransferError::Io)?;
        let mut admitted = [0; 8];
        connection
            .read_exact(&mut admitted)
            .map_err(TransferError::Io)?;
        if admitted != ADMITTED {
            return Err(TransferError::Refused);
        }
        connection
            .write_all(&pending.body)
            .and_then(|()| connection.flush())
            .map_err(|_| TransferError::Unconfirmed)?;
        let mut receipt = [0; REPLY_BYTES];
        connection
            .read_exact(&mut receipt)
            .map_err(|_| TransferError::Unconfirmed)?;
        if receipt[..8] != STORED || receipt[8..] != pending.receipt.sha256 || !active() {
            return Err(TransferError::Unconfirmed);
        }
        ledger
            .acknowledge_managed_audit(self.binding, pending.receipt)
            .map_err(TransferError::Journal)?;
        Ok(true)
    }
}

#[cfg(windows)]
pub(crate) use cancellation::StopDelivery;

#[cfg(windows)]
mod cancellation {
    use std::{
        io,
        net::{Shutdown, TcpStream},
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    #[derive(Default)]
    pub(crate) struct StopDelivery {
        stopped: AtomicBool,
        socket: Mutex<Option<TcpStream>>,
    }

    impl StopDelivery {
        pub(crate) fn stopped(&self) -> bool {
            self.stopped.load(Ordering::Acquire)
        }

        pub(crate) fn request_stop(&self) {
            self.stopped.store(true, Ordering::Release);
            if let Ok(mut watched) = self.socket.lock()
                && let Some(socket) = watched.take()
            {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }

        pub(super) fn watch(&self, socket: &TcpStream) -> io::Result<()> {
            let mut watched = self
                .socket
                .lock()
                .map_err(|_| io::Error::other("audit delivery stop state is unavailable"))?;
            if self.stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            *watched = Some(socket.try_clone()?);
            Ok(())
        }

        pub(super) fn clear(&self) {
            if let Ok(mut watched) = self.socket.lock() {
                watched.take();
            }
        }
    }
}

/// Run the dedicated TLS receiver. Each registered vault has a distinct
/// independently managed upload token digest.
pub fn start_receiver(
    listener: TcpListener,
    endpoint: HostEndpoint,
    mut receiver: Receiver,
    credentials: BTreeMap<VaultId, [u8; 32]>,
) -> Result<HostListener, TransferError> {
    let unique: std::collections::BTreeSet<_> = credentials.values().copied().collect();
    if credentials.is_empty() || unique.len() != credentials.len() || unique.contains(&[0; 32]) {
        return Err(TransferError::Refused);
    }
    for &vault in credentials.keys() {
        receiver
            .register_vault(vault)
            .map_err(TransferError::Archive)?;
    }
    let receiver = Mutex::new(receiver);
    HostListener::start_controlled(listener, endpoint, 8, move |connection, stopped| {
        let _ = serve_upload(connection, &receiver, &credentials, stopped);
    })
    .map_err(TransferError::Io)
}

fn serve_upload(
    mut connection: Connection,
    receiver: &Mutex<Receiver>,
    credentials: &BTreeMap<VaultId, [u8; 32]>,
    stopped: &AtomicBool,
) -> Result<(), TransferError> {
    let deadline = Instant::now() + DEADLINE;
    connection.set_absolute_deadline(deadline);
    let mut header = Zeroizing::new([0; HEADER_BYTES]);
    connection
        .read_exact(header.as_mut_slice())
        .map_err(TransferError::Io)?;
    let vault = VaultId(header[8..24].try_into().unwrap());
    let digest: [u8; 32] = Sha256::digest(&header[24..56]).into();
    let length = u32::from_le_bytes(header[88..].try_into().unwrap()) as usize;
    if header[..8] != UPLOAD
        || vault.0 == [0; 16]
        || !(1..=MAX_MANAGED_BATCH_BYTES).contains(&length)
        || !credentials
            .get(&vault)
            .is_some_and(|value| bool::from(value.ct_eq(&digest)))
    {
        return Err(TransferError::Refused);
    }
    let sha256 = header[56..88].try_into().unwrap();
    drop(header);
    connection
        .write_all(&ADMITTED)
        .and_then(|()| connection.flush())
        .map_err(TransferError::Io)?;
    let mut body = vec![0; length];
    connection
        .read_exact(&mut body)
        .map_err(TransferError::Io)?;
    let receipt = {
        let mut receiver = receiver.lock().map_err(|_| TransferError::Unconfirmed)?;
        if Instant::now() >= deadline || stopped.load(Ordering::Acquire) {
            return Err(TransferError::Unconfirmed);
        }
        receiver
            .append(vault, &body, sha256)
            .map_err(TransferError::Archive)?
    };
    let mut reply = [0; REPLY_BYTES];
    reply[..8].copy_from_slice(&STORED);
    reply[8..].copy_from_slice(&receipt.sha256);
    connection
        .write_all(&reply)
        .and_then(|()| connection.flush())
        .map_err(|_| TransferError::Unconfirmed)
}
