#![cfg(windows)]

use std::{
    collections::BTreeMap,
    env, fs, io,
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use native_tls::Identity;
use sha2::{Digest, Sha256};
use vault_core::policy::PrincipalId;
use vault_protocol::VaultId;
use vault_service::sharing::{
    ConnectError, ExchangeError, HostEndpoint, HostTrust, SharedRecipientDirectory,
    kerberos::{self, KerberosHost},
};
use zeroize::Zeroizing;

const VAULT: VaultId = VaultId([1; 16]);
const PRINCIPAL: PrincipalId = PrincipalId([2; 16]);
const ENROLLMENT: [u8; 16] = [3; 16];

enum Case {
    Allowed,
    Unlisted,
    WrongService,
    WrongHost,
}

impl Case {
    fn configured() -> Self {
        match setting("MEXASAFE_KERBEROS_CASE").as_str() {
            "allowed" => Self::Allowed,
            "unlisted" => Self::Unlisted,
            "wrong-service" => Self::WrongService,
            "wrong-host" => Self::WrongHost,
            _ => panic!("expected allowed, unlisted, wrong-service, or wrong-host"),
        }
    }
}

fn setting(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is required for the Windows Kerberos fixture"))
}

fn address() -> SocketAddr {
    let address: SocketAddr = setting("MEXASAFE_KERBEROS_ADDRESS").parse().unwrap();
    assert!(!address.ip().is_unspecified() && address.port() != 0);
    address
}

fn accept_one(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                return socket;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "recipient did not connect");
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => panic!("could not accept test connection: {error}"),
        }
    }
}

fn host_endpoint() -> HostEndpoint {
    if let Ok(owner) = env::var("MEXASAFE_KERBEROS_CERTIFICATE_OWNER_SID") {
        let leaf = fs::read(setting("MEXASAFE_KERBEROS_SERVICE_LEAF_DER")).unwrap();
        let pin: [u8; 32] = Sha256::digest(leaf).into();
        assert!(HostEndpoint::from_service_certificate("S-1-5-18", pin).is_err());
        let mut unrelated_pin = pin;
        unrelated_pin[0] ^= 1;
        assert!(HostEndpoint::from_service_certificate(&owner, unrelated_pin).is_err());
        return HostEndpoint::from_service_certificate(&owner, pin).unwrap();
    }
    let pkcs12 = Zeroizing::new(fs::read(setting("MEXASAFE_KERBEROS_SERVER_PFX")).unwrap());
    let password = Zeroizing::new(setting("MEXASAFE_KERBEROS_PFX_PASSWORD"));
    HostEndpoint::new(Identity::from_pkcs12(&pkcs12, &password).unwrap()).unwrap()
}

#[test]
#[ignore = "requires a disposable domain-joined Windows host and recipient"]
fn host_verifies_shared_kerberos_account() {
    let case = Case::configured();
    let sid = setting("MEXASAFE_KERBEROS_ALLOWED_SID");
    let directory = SharedRecipientDirectory::from_policy(
        &BTreeMap::from([(sid.clone(), PRINCIPAL)]),
        &BTreeMap::from([((PRINCIPAL, VAULT), ENROLLMENT)]),
        [(sid, VAULT)],
    )
    .unwrap();
    let endpoint = host_endpoint();
    let kerberos = KerberosHost::new().unwrap();
    let listener = TcpListener::bind(address()).unwrap();
    println!("Listening for one disposable Kerberos fixture connection");
    let connection = endpoint.accept(accept_one(listener));
    if matches!(case, Case::WrongHost) {
        assert!(connection.is_err());
        return;
    }
    let connection = connection.unwrap();
    let result = if env::var("MEXASAFE_KERBEROS_VAULT_SELECTION").as_deref() == Ok("1") {
        kerberos.authenticate_selected_vault(connection, &directory)
    } else {
        kerberos.authenticate_recipient(connection, &directory, VAULT)
    };
    match case {
        Case::Allowed => {
            assert!(
                result.is_ok(),
                "host account verification failed: {:?}",
                result.err()
            );
        }
        Case::Unlisted => {
            assert!(matches!(
                result,
                Err(kerberos::Error::Recipient(ExchangeError::WrongEnrollment))
            ));
        }
        Case::WrongService => {
            assert!(matches!(
                result,
                Err(kerberos::Error::Io(_) | kerberos::Error::Native(_))
            ));
        }
        Case::WrongHost => unreachable!(),
    }
}

#[test]
#[ignore = "requires a disposable domain-joined Windows host and recipient"]
fn recipient_verifies_shared_kerberos_service() {
    let case = Case::configured();
    let root = fs::read(setting("MEXASAFE_KERBEROS_CA_DER")).unwrap();
    let leaf = fs::read(setting("MEXASAFE_KERBEROS_HOST_DER")).unwrap();
    let trust = HostTrust::new(
        setting("MEXASAFE_KERBEROS_HOST_NAME"),
        &root,
        Sha256::digest(leaf).into(),
    )
    .unwrap();
    let connection = trust.connect(address());
    if matches!(case, Case::WrongHost) {
        assert!(matches!(connection, Err(ConnectError::WrongHost)));
        return;
    }
    let result =
        kerberos::authenticate_client(connection.unwrap(), &setting("MEXASAFE_KERBEROS_SPN"));
    match case {
        Case::Allowed => {
            assert!(
                result.is_ok(),
                "recipient account verification failed: {:?}",
                result.err()
            );
        }
        Case::Unlisted => {
            assert!(matches!(result, Err(kerberos::Error::Io(_))));
        }
        Case::WrongService => {
            assert!(matches!(
                result,
                Err(kerberos::Error::Io(_) | kerberos::Error::Native(_))
            ));
        }
        Case::WrongHost => unreachable!(),
    }
}
