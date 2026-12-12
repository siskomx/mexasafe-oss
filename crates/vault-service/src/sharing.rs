//! TLS and compatibility checks for the shared-vault transport.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use native_tls::{
    Certificate, HandshakeError, Identity, Protocol, TlsAcceptor, TlsConnector, TlsStream,
};
use sha2::{Digest, Sha256};
use vault_protocol::sharing as protocol;

#[cfg(windows)]
mod enrollment;
#[cfg(windows)]
#[allow(unsafe_code)]
mod host_certificate;
#[cfg(windows)]
pub(crate) use enrollment::{
    SharedEnrollmentCommitted, SharedEnrollmentPrepared, SharedEnrollmentStatus,
};
mod host_route;
#[cfg(windows)]
pub use enrollment::{
    Error as SharedEnrollmentExchangeError, SharedEnrollmentClient, SharedEnrollmentConfirmation,
};
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod kerberos;
mod listener;
mod reader_evidence;
mod recipient;
mod recipient_broker;
pub use recipient::approval::{PreparedLocalSharedView, PreparedSharedView};
mod recipient_directory;
#[cfg(windows)]
pub(crate) use recipient::StagedCommit;
#[cfg(windows)]
pub use recipient::windows_reader::SharedAdapterReadRequest;
#[cfg(windows)]
pub(crate) use recipient::windows_reader::{SharedSnapshotRequest, StagedSharedSnapshot};
pub use recipient::{
    AuthenticatedRecipientConnection, ExchangeError, ReceivedRecipientAssertion,
    RecipientChallenge, RequestedDocumentConnection, SharedDocumentClient,
    SharedDocumentConnection, SharedDocumentMonitor, SharedRead, SubmittedRecipientAssertion,
    VerifiedRecipientAssertion,
};

#[cfg(windows)]
pub use host_route::SharedHostOpenError;
pub use host_route::SharedHostRoute;
pub(crate) use host_route::valid_tls_name;
pub use listener::HostListener;
pub(crate) use reader_evidence::EndpointPins;
pub use reader_evidence::{PendingReaderEvidence, VerifiedReaderEvidence};
#[cfg(windows)]
pub use recipient_broker::windows::WindowsBrokerSigningKey;
pub use recipient_broker::{BrokerVerifiedDocument, ReaderVerifiedDocument, SharedBrokerTrust};
pub use recipient_directory::{
    BoundRecipientConnection, PendingRecipientChallenge, RequestedVaultConnection,
    SharedRecipientDirectory,
};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Host identity obtained through protected policy or confirmed with the owner
/// independently of the network connection.
pub struct HostTrust {
    tls_name: String,
    leaf_sha256: [u8; 32],
    connector: TlsConnector,
}

#[derive(Debug)]
pub enum ConnectError {
    InvalidTrust,
    Socket(io::Error),
    Tls(native_tls::Error),
    IncompleteHandshake,
    WrongHost,
    Compatibility(protocol::Error),
}

impl HostTrust {
    #[cfg(windows)]
    pub(super) fn tls_name(&self) -> &str {
        &self.tls_name
    }

    pub fn new(
        tls_name: String,
        trust_anchor_der: &[u8],
        leaf_sha256: [u8; 32],
    ) -> Result<Self, ConnectError> {
        if tls_name.is_empty() || leaf_sha256 == [0; 32] {
            return Err(ConnectError::InvalidTrust);
        }
        let anchor = Certificate::from_der(trust_anchor_der).map_err(ConnectError::Tls)?;
        let connector = TlsConnector::builder()
            .min_protocol_version(Some(Protocol::Tlsv12))
            .disable_built_in_roots(true)
            .add_root_certificate(anchor)
            .build()
            .map_err(ConnectError::Tls)?;
        Ok(Self {
            tls_name,
            leaf_sha256,
            connector,
        })
    }

    /// Check the exact host identity before sending the compatibility preface.
    pub fn connect(&self, locator: SocketAddr) -> Result<Connection, ConnectError> {
        self.connect_with_socket(locator, CONNECTION_TIMEOUT, |_| Ok(()))
    }

    pub(crate) fn connect_with_socket(
        &self,
        locator: SocketAddr,
        timeout: Duration,
        connected: impl FnOnce(&TcpStream) -> io::Result<()>,
    ) -> Result<Connection, ConnectError> {
        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        let socket = TcpStream::connect_timeout(&locator, timeout).map_err(ConnectError::Socket)?;
        connected(&socket).map_err(ConnectError::Socket)?;
        let mut stream = self
            .connector
            .connect(&self.tls_name, TimedSocket::new(socket, deadline))
            .map_err(handshake_error)?;
        let certificate = stream
            .peer_certificate()
            .map_err(ConnectError::Tls)?
            .ok_or(ConnectError::WrongHost)?;
        let der = certificate.to_der().map_err(ConnectError::Tls)?;
        let actual: [u8; 32] = Sha256::digest(der).into();
        if actual != self.leaf_sha256 {
            return Err(ConnectError::WrongHost);
        }
        stream
            .write_all(&protocol::HELLO)
            .and_then(|()| stream.flush())
            .map_err(ConnectError::Socket)?;
        let mut reply = [0; protocol::PREFACE_BYTES];
        stream
            .read_exact(&mut reply)
            .map_err(ConnectError::Socket)?;
        protocol::check_reply(&reply).map_err(ConnectError::Compatibility)?;
        Connection::ready(Transport::Native(stream), ConnectionSide::Recipient)
    }
}

/// Pre-authentication endpoint. The service supplies the host identity and an
/// accepted socket. Recipient authority is established by a later exchange.
pub struct HostEndpoint(HostAcceptor);

enum HostAcceptor {
    Native(TlsAcceptor),
    #[cfg(windows)]
    ServiceCertificate(host_certificate::ServiceCertificate),
}

impl HostEndpoint {
    pub fn new(identity: Identity) -> Result<Self, ConnectError> {
        TlsAcceptor::builder(identity)
            .min_protocol_version(Some(Protocol::Tlsv12))
            .build()
            .map(|acceptor| Self(HostAcceptor::Native(acceptor)))
            .map_err(ConnectError::Tls)
    }

    /// Use the service account's provisioned certificate and native CNG key.
    /// The expected account and leaf digest come from protected policy.
    #[cfg(windows)]
    pub fn from_service_certificate(owner: &str, leaf_sha256: [u8; 32]) -> io::Result<Self> {
        host_certificate::ServiceCertificate::open(owner, leaf_sha256)
            .map(|certificate| Self(HostAcceptor::ServiceCertificate(certificate)))
    }

    pub fn accept(&self, socket: TcpStream) -> Result<Connection, ConnectError> {
        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        let socket = TimedSocket::new(socket, deadline);
        let mut stream = match &self.0 {
            HostAcceptor::Native(acceptor) => {
                Transport::Native(acceptor.accept(socket).map_err(handshake_error)?)
            }
            #[cfg(windows)]
            HostAcceptor::ServiceCertificate(certificate) => certificate.accept(socket)?,
        };
        let mut hello = [0; protocol::PREFACE_BYTES];
        stream
            .read_exact(&mut hello)
            .map_err(ConnectError::Socket)?;
        let reply = match protocol::check_hello(&hello) {
            Ok(()) => protocol::ACCEPTED,
            Err(protocol::Error::UnsupportedVersion) => protocol::UNSUPPORTED,
            Err(error) => return Err(ConnectError::Compatibility(error)),
        };
        stream
            .write_all(&reply)
            .and_then(|()| stream.flush())
            .map_err(ConnectError::Socket)?;
        if reply == protocol::UNSUPPORTED {
            return Err(ConnectError::Compatibility(
                protocol::Error::UnsupportedVersion,
            ));
        }
        Connection::ready(stream, ConnectionSide::Host)
    }
}

fn handshake_error(error: HandshakeError<TimedSocket>) -> ConnectError {
    match error {
        HandshakeError::Failure(error) => ConnectError::Tls(error),
        HandshakeError::WouldBlock(_) => ConnectError::IncompleteHandshake,
    }
}

/// Encrypted compatible transport. An accepted connection carries no grant.
pub struct Connection(Transport, ConnectionSide);

enum Transport {
    Native(TlsStream<TimedSocket>),
    #[cfg(windows)]
    ServiceCertificate(schannel::tls_stream::TlsStream<TimedSocket>, Vec<u8>),
}

impl Transport {
    fn get_ref(&self) -> &TimedSocket {
        match self {
            Self::Native(stream) => stream.get_ref(),
            #[cfg(windows)]
            Self::ServiceCertificate(stream, _) => stream.get_ref(),
        }
    }

    fn get_mut(&mut self) -> &mut TimedSocket {
        match self {
            Self::Native(stream) => stream.get_mut(),
            #[cfg(windows)]
            Self::ServiceCertificate(stream, _) => stream.get_mut(),
        }
    }

    fn tls_server_end_point(&self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Native(stream) => stream.tls_server_end_point().map_err(io::Error::other),
            #[cfg(windows)]
            Self::ServiceCertificate(_, binding) => Ok(Some(binding.clone())),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ConnectionSide {
    Host,
    Recipient,
}

impl Connection {
    pub(crate) fn set_absolute_deadline(&mut self, deadline: Instant) {
        self.0.get_mut().deadline = Some(deadline);
    }

    fn ready(mut stream: Transport, side: ConnectionSide) -> Result<Self, ConnectError> {
        stream
            .get_mut()
            .finish_handshake()
            .map_err(ConnectError::Socket)?;
        Ok(Self(stream, side))
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Native(stream) => stream.read(buffer),
            #[cfg(windows)]
            Self::ServiceCertificate(stream, _) => stream.read(buffer),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Native(stream) => stream.write(buffer),
            #[cfg(windows)]
            Self::ServiceCertificate(stream, _) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Native(stream) => stream.flush(),
            #[cfg(windows)]
            Self::ServiceCertificate(stream, _) => stream.flush(),
        }
    }
}

struct TimedSocket {
    socket: TcpStream,
    deadline: Option<Instant>,
}

impl TimedSocket {
    fn new(socket: TcpStream, deadline: Instant) -> Self {
        Self {
            socket,
            deadline: Some(deadline),
        }
    }

    fn remaining(&self) -> io::Result<Option<Duration>> {
        self.deadline
            .map(|deadline| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Ok(remaining)
            })
            .transpose()
    }

    fn finish_handshake(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.socket.set_read_timeout(Some(IO_TIMEOUT))?;
        self.socket.set_write_timeout(Some(IO_TIMEOUT))?;
        self.deadline = None;
        Ok(())
    }
}

impl Read for TimedSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(remaining) = self.remaining()? {
            self.socket.set_read_timeout(Some(remaining))?;
        }
        self.socket.read(buffer)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if let Some(remaining) = self.remaining()? {
            self.socket.set_write_timeout(Some(remaining))?;
        }
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
