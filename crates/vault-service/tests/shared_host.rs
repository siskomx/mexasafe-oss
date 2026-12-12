use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use native_tls::{Certificate, Identity, TlsAcceptor, TlsConnector};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use vault_core::{
    policy::{Grant, PrincipalId},
    storage::{
        envelope::{
            CollectionIdentity, CollectionKey, RecipientIdentity, RecipientKey, RecipientKind,
        },
        manifest::{Entry, ManifestId, Name},
        sqlite::Store,
    },
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, VaultId, VersionId,
    broker::{Mode, Open, Refusal, resources},
    sharing as protocol,
};
use vault_service::{
    auth::{
        AssertionRequest,
        ledger::{EnrollmentRecord, Ledger, LedgerKey, catalog::Resource},
        presence::Observation,
        prompt::verify_capture,
    },
    coordinator::{
        self, ApprovalIntent, AuthenticationAttempt, AuthenticationEvidence, Coordinator,
        DocumentTarget, SharedDocumentApproval,
    },
    sessions::{Denied, ExecutionIdentity, PresenceProfile, RevokeReason},
    sharing::{
        ConnectError, ExchangeError, HostEndpoint, HostListener, HostTrust,
        PreparedLocalSharedView, SharedBrokerTrust, SharedHostRoute, SharedRead,
        SharedRecipientDirectory,
    },
};
use zeroize::Zeroizing;

fn run_exchange<C, H: Send + 'static>(
    host: impl FnOnce(TcpStream) -> H + Send + 'static,
    recipient: impl FnOnce(SocketAddr) -> C,
) -> (C, H) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let locator = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        host(socket)
    });
    let result = recipient(locator);
    (result, worker.join().unwrap())
}

fn sends_data_before_host_verification(
    certificate: &[u8],
    trust: HostTrust,
) -> (ConnectError, bool) {
    let identity = Identity::from_pkcs12(certificate, "fixture-only").unwrap();
    let acceptor = TlsAcceptor::new(identity).unwrap();
    let (result, received) = run_exchange(
        move |socket| {
            let Ok(mut tls) = acceptor.accept(socket) else {
                return false;
            };
            let mut marker = [0; 1];
            tls.read_exact(&mut marker).is_ok()
        },
        |locator| trust.connect(locator),
    );
    (result.err().expect("host verification must fail"), received)
}

#[test]
#[ignore = "requires disposable identities from tests/fixtures/shared-host.sh"]
fn listener_bounds_connections_and_closes_active_transport_on_lifecycle_changes() {
    let fixtures = PathBuf::from(std::env::var_os("MEXASAFE_SHARED_HOST_FIXTURE").unwrap());
    let anchor = fs::read(fixtures.join("ca.der")).unwrap();
    let leaf = fs::read(fixtures.join("host.der")).unwrap();
    let host = fs::read(fixtures.join("host.p12")).unwrap();
    let trust = HostTrust::new("localhost".into(), &anchor, Sha256::digest(leaf).into()).unwrap();
    let endpoint =
        || HostEndpoint::new(Identity::from_pkcs12(&host, "fixture-only").unwrap()).unwrap();

    for capacity in [0, 65] {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let result = HostListener::start(socket, endpoint(), capacity, |_| {});
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let (finished, completion) = mpsc::channel();
    let server = HostListener::start(socket, endpoint(), 1, move |mut connection| {
        connection.write_all(&[42]).unwrap();
        connection.flush().unwrap();
        let completed = connection.read_exact(&mut [0]).is_ok();
        finished.send(completed).unwrap();
    })
    .unwrap();
    server.require_running().unwrap();

    let mut client = trust.connect(address).unwrap();
    let mut ready = [0];
    client.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [42]);
    assert!(trust.connect(address).is_err());
    assert!(completion.try_recv().is_err());

    client.write_all(&[1]).unwrap();
    client.flush().unwrap();
    assert!(completion.recv_timeout(Duration::from_secs(2)).unwrap());
    let closure = client.read_exact(&mut [0]).unwrap_err();
    assert!(!matches!(
        closure.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    let mut client = trust.connect(address).unwrap();
    client.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [42]);
    server.disconnect_clients().unwrap();
    assert!(!completion.recv_timeout(Duration::from_secs(2)).unwrap());
    assert!(client.read_exact(&mut [0]).is_err());
    server.require_running().unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut client = loop {
        if let Ok(connection) = trust.connect(address) {
            break connection;
        }
        assert!(
            Instant::now() < deadline,
            "listener did not accept reconnect"
        );
        thread::sleep(Duration::from_millis(10));
    };
    client.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [42]);
    server
        .shutdown_by(Instant::now() + Duration::from_secs(2))
        .unwrap();
    assert!(!completion.try_recv().unwrap());
    assert!(client.read_exact(&mut [0]).is_err());
    assert!(TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_err());
}

#[test]
#[ignore = "requires disposable identities from tests/fixtures/shared-host.sh"]
fn host_is_verified_before_recipient_data_is_sent() {
    let fixtures = PathBuf::from(std::env::var_os("MEXASAFE_SHARED_HOST_FIXTURE").unwrap());
    let anchor = fs::read(fixtures.join("ca.der")).unwrap();
    let leaf = fs::read(fixtures.join("host.der")).unwrap();
    let alternate = fs::read(fixtures.join("alternate.der")).unwrap();
    let host = fs::read(fixtures.join("host.p12")).unwrap();
    let other_host = fs::read(fixtures.join("alternate.p12")).unwrap();
    let pin = Sha256::digest(leaf).into();

    let trusted = || HostTrust::new("localhost".into(), &anchor, pin).unwrap();
    let (error, sent) = sends_data_before_host_verification(&other_host, trusted());
    assert!(matches!(error, ConnectError::WrongHost) && !sent);

    let wrong_name = HostTrust::new("incorrect.example.invalid".into(), &anchor, pin).unwrap();
    let (error, sent) = sends_data_before_host_verification(&host, wrong_name);
    assert!(matches!(error, ConnectError::Tls(_)) && !sent);

    let wrong_anchor = HostTrust::new("localhost".into(), &alternate, pin).unwrap();
    let (error, sent) = sends_data_before_host_verification(&host, wrong_anchor);
    assert!(matches!(error, ConnectError::Tls(_)) && !sent);
}

#[test]
#[ignore = "requires disposable identities from tests/fixtures/shared-host.sh"]
fn host_and_recipient_check_shared_protocol_before_exposing_connections() {
    let fixtures = PathBuf::from(std::env::var_os("MEXASAFE_SHARED_HOST_FIXTURE").unwrap());
    let anchor = fs::read(fixtures.join("ca.der")).unwrap();
    let leaf = fs::read(fixtures.join("host.der")).unwrap();
    let host = fs::read(fixtures.join("host.p12")).unwrap();
    let pin = Sha256::digest(leaf).into();
    let identity = || Identity::from_pkcs12(&host, "fixture-only").unwrap();
    let trust = HostTrust::new("localhost".into(), &anchor, pin).unwrap();

    let endpoint = HostEndpoint::new(identity()).unwrap();
    let (marker, received) = run_exchange(
        move |socket| {
            let mut connection = endpoint.accept(socket).unwrap();
            let mut marker = [0; 1];
            connection.read_exact(&mut marker).unwrap();
            connection.write_all(&marker).unwrap();
            connection.flush().unwrap();
            marker
        },
        |locator| {
            let route = SharedHostRoute::new(
                VaultId([1; 16]),
                locator,
                "localhost".into(),
                "Mexasafe/localhost".into(),
                pin,
                &anchor,
            )
            .unwrap();
            let mut connection = route.connect().unwrap();
            connection.write_all(&[42]).unwrap();
            connection.flush().unwrap();
            let mut marker = [0; 1];
            connection.read_exact(&mut marker).unwrap();
            marker
        },
    );
    assert_eq!(marker, [42]);
    assert_eq!(received, marker);

    let connector = TlsConnector::builder()
        .add_root_certificate(Certificate::from_der(&anchor).unwrap())
        .build()
        .unwrap();
    let endpoint = HostEndpoint::new(identity()).unwrap();
    let mut old_client = protocol::HELLO;
    old_client[5] = 0;
    let (reply, accepted) = run_exchange(
        move |socket| endpoint.accept(socket),
        |locator| {
            let mut tls = connector
                .connect("localhost", TcpStream::connect(locator).unwrap())
                .unwrap();
            tls.write_all(&old_client).unwrap();
            tls.flush().unwrap();
            let mut reply = [0; protocol::PREFACE_BYTES];
            tls.read_exact(&mut reply).unwrap();
            reply
        },
    );
    assert_eq!(reply, protocol::UNSUPPORTED);
    assert!(matches!(
        accepted,
        Err(ConnectError::Compatibility(
            protocol::Error::UnsupportedVersion
        ))
    ));

    let acceptor = TlsAcceptor::new(identity()).unwrap();
    let (result, hello) = run_exchange(
        move |socket| {
            let mut tls = acceptor.accept(socket).unwrap();
            let mut hello = [0; protocol::PREFACE_BYTES];
            tls.read_exact(&mut hello).unwrap();
            tls.write_all(&protocol::UNSUPPORTED).unwrap();
            tls.flush().unwrap();
            hello
        },
        |locator| trust.connect(locator),
    );
    assert_eq!(hello, protocol::HELLO);
    assert!(matches!(
        result,
        Err(ConnectError::Compatibility(
            protocol::Error::UnsupportedVersion
        ))
    ));
}

#[test]
#[ignore = "requires disposable identities from tests/fixtures/shared-host.sh"]
fn recipient_signature_is_verified_on_its_originating_connection() {
    const RP: &str = "vault.example.invalid";
    const ACCOUNT: &str = "S-1-5-21-101-102-103-1001";
    const CREDENTIAL: &[u8] = b"fixture-credential";
    const FILE: ResourceId = ResourceId([11; 16]);
    const MISSING_ROUTE: ResourceId = ResourceId([12; 16]);
    const UNGRANTED: ResourceId = ResourceId([13; 16]);
    const PROFILE: ProfileId = ProfileId([12; 16]);
    const RECIPIENT: RecipientIdentity = RecipientIdentity {
        vault: VaultId([1; 16]),
        principal: PrincipalId([2; 16]),
        kind: RecipientKind::Credential,
        record_id: [3; 16],
        key_id: [4; 16],
    };

    let fixtures = PathBuf::from(std::env::var_os("MEXASAFE_SHARED_HOST_FIXTURE").unwrap());
    let anchor = fs::read(fixtures.join("ca.der")).unwrap();
    let leaf = fs::read(fixtures.join("host.der")).unwrap();
    let host = fs::read(fixtures.join("host.p12")).unwrap();
    let trust = HostTrust::new("localhost".into(), &anchor, Sha256::digest(leaf).into()).unwrap();
    let identity = || Identity::from_pkcs12(&host, "fixture-only").unwrap();
    let signer = SigningKey::from_slice(&[7; 32]).unwrap();
    let directory = Arc::new(
        SharedRecipientDirectory::from_policy(
            &BTreeMap::from([(ACCOUNT.into(), RECIPIENT.principal)]),
            &BTreeMap::from([((RECIPIENT.principal, RECIPIENT.vault), RECIPIENT.record_id)]),
            [(ACCOUNT.into(), RECIPIENT.vault)],
        )
        .unwrap(),
    );
    let ledger_key = || LedgerKey::from_protected_storage(RECIPIENT.vault, Zeroizing::new([5; 32]));
    let ledger_path = fixtures.join("network-enrollment.db");
    let mut ledger = Ledger::create(&ledger_path, ledger_key()).unwrap();
    ledger
        .insert(
            EnrollmentRecord::new(
                RECIPIENT,
                RP,
                CREDENTIAL,
                signer
                    .verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .try_into()
                    .unwrap(),
                [6; 32],
            )
            .unwrap(),
        )
        .unwrap();
    let collection = CollectionIdentity {
        vault: RECIPIENT.vault,
        collection: [13; 16],
        key_id: [14; 16],
    };
    let key = Arc::new(CollectionKey::generate(collection).unwrap());
    let recipient = RecipientKey::from_verified_prf(RECIPIENT, Zeroizing::new([15; 32])).unwrap();
    for resource in [FILE, UNGRANTED] {
        ledger
            .set_resource(
                resource,
                RECIPIENT.record_id,
                Resource {
                    name: Name::new("synthetic document").unwrap(),
                    directories: Vec::new(),
                    collection,
                    envelope: recipient.wrap_collection(&key).unwrap(),
                },
            )
            .unwrap();
    }

    let serve = |endpoint: HostEndpoint, mut ledger: Ledger| {
        let directory = Arc::clone(&directory);
        move |socket| {
            let connection = endpoint.accept(socket).unwrap();
            connection
                .receive_shared_vault()?
                .bind_recipient(&directory, ACCOUNT)?
                .prepare_challenge(&ledger, Instant::now() + Duration::from_secs(10))?
                .receive_assertion()?
                .verify(&mut ledger)
                .and_then(|verified| verified.acknowledge())
                .map(|authenticated| (authenticated, ledger))
        }
    };
    let connect_vault = |locator| {
        trust
            .connect(locator)
            .unwrap()
            .request_shared_vault(RECIPIENT.vault)
            .unwrap()
    };
    let authenticate_client = |locator, counter: u32| {
        let challenge = connect_vault(locator)
            .receive_recipient_challenge(RP, CREDENTIAL)
            .unwrap();
        let offer = challenge.challenge();
        let request =
            AssertionRequest::new(offer.rp_id, offer.credential, offer.challenge, [0; 32]).unwrap();
        let mut data = Sha256::digest(offer.rp_id).to_vec();
        data.push(0x05);
        data.extend(counter.to_be_bytes());
        let mut signed = data.clone();
        signed.extend(Sha256::digest(request.client_data()));
        let signature: Signature = signer.sign(&signed);
        let signature = signature.to_der();
        let assertion = protocol::recipient::Assertion {
            credential: CREDENTIAL,
            authenticator_data: &data,
            signature: signature.as_bytes(),
        };
        let connection = challenge.submit(assertion).unwrap().confirm().unwrap();
        (connection, assertion.encode().unwrap())
    };
    let coordinator = || {
        Coordinator::new(
            [1; 8],
            2,
            vec![Grant {
                principal: RECIPIENT.principal,
                vault: RECIPIENT.vault,
                resources: vec![FILE, MISSING_ROUTE],
                operations: vec![Operation::View],
            }],
        )
    };
    let approval = |authority: &Coordinator| SharedDocumentApproval {
        recipient: RECIPIENT,
        resource: FILE,
        profile: PROFILE,
        mode: Mode::View,
        expires_at: authority.now() + 60_000,
        presence_valid_until: authority.now() + 60_000,
    };
    let scope = protocol::document::Open {
        vault: RECIPIENT.vault,
        resource: FILE,
        profile: PROFILE,
        mode: Mode::View,
    };
    let endpoint = HostEndpoint::new(identity()).unwrap();
    let authenticate = serve(endpoint, ledger);
    let store_path = fixtures.join("shared-documents.db");
    let mut store = Store::create(&store_path, collection).unwrap();
    let chunk_limit = vault_protocol::document::MAX_CONTENT_BYTES;
    let mut payload = vec![0x25; chunk_limit];
    payload.extend_from_slice(b"second range");
    let version = VersionId([17; 16]);
    let file = store
        .stage_object(&key, FILE, version, payload.len() as u64, &payload[..])
        .unwrap();
    let manifest = ManifestId {
        directory: [18; 16],
        revision: [19; 16],
    };
    store
        .stage_directory(
            &key,
            manifest,
            &[Entry {
                name: Name::new("synthetic document").unwrap(),
                target: file,
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, None, manifest).unwrap();
    store.publish(prepared).unwrap();
    let host_key = Arc::clone(&key);
    let later = VersionId([21; 16]);
    let later_length = chunk_limit + 13;
    let (sent, verified) = run_exchange(
        move |socket| {
            let key = host_key;
            let (authenticated, ledger) = authenticate(socket)?;
            let authority = coordinator();
            let requested = authenticated.receive_document_selection(&authority, &ledger)?;
            assert_eq!(requested.request(), scope);
            let identity = requested.recipient();
            let approval = approval(&authority);
            let unrelated = authority
                .activate_shared_document(&ledger, approval)
                .unwrap();
            let mut document = requested.activate_document(&authority, &ledger, approval)?;
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            let wrong_key = CollectionKey::generate(CollectionIdentity {
                collection: [20; 16],
                ..collection
            })
            .unwrap();
            assert!(matches!(
                document.prepare_document_read(&ledger, &store, &wrong_key),
                Err(ExchangeError::Document(_))
            ));
            let read = document.prepare_document_read(&ledger, &store, &key)?;
            assert_eq!(
                read,
                SharedRead {
                    version,
                    length: payload.len() as u32
                }
            );
            assert!(matches!(
                document.read_document_chunk(version, 1, 1, |_| panic!("offset skipped")),
                Err(ExchangeError::InvalidDocumentRead)
            ));
            assert!(matches!(
                document.read_document_chunk(version, 0, 1, |_| panic!(
                    "snapshot survived invalid read"
                )),
                Err(ExchangeError::InvalidDocumentRead)
            ));
            assert_eq!(read, document.prepare_document_read(&ledger, &store, &key)?);
            let replacement = vec![0x3a; later_length];
            let object = store
                .stage_object(
                    &key,
                    FILE,
                    later,
                    replacement.len() as u64,
                    replacement.as_slice(),
                )
                .unwrap();
            let edited = ManifestId {
                revision: [22; 16],
                ..manifest
            };
            store
                .stage_directory(
                    &key,
                    edited,
                    &[Entry {
                        name: Name::new("synthetic document").unwrap(),
                        target: object,
                    }],
                )
                .unwrap();
            let prior = store.head(&key).unwrap().unwrap();
            let prepared = store.prepare(&key, Some(prior), edited).unwrap();
            store.publish(prepared).unwrap();
            let mut staged = Zeroizing::new(Vec::with_capacity(payload.len()));
            let mut offset = 0;
            for chunk in payload.chunks(chunk_limit) {
                document.read_document_chunk(version, offset, chunk.len() as u32, |bytes| {
                    staged.extend_from_slice(bytes);
                    Ok(())
                })?;
                offset += chunk.len() as u32;
            }
            assert_eq!(*staged, payload);
            assert!(matches!(
                document.read_document_chunk(version, 0, 1, |_| panic!("snapshot reused")),
                Err(ExchangeError::InvalidDocumentRead)
            ));
            assert_eq!(
                document.prepare_document_read(&ledger, &store, &key)?,
                SharedRead {
                    version: later,
                    length: replacement.len() as u32
                },
            );
            let mut buffer = [0; 1];
            document.read_request(&mut buffer)?;
            assert_eq!(
                document.with_access(FILE, PROFILE, Operation::View, || buffer)?,
                [42]
            );
            assert!(matches!(
                document.read_request(&mut buffer),
                Err(ExchangeError::Io(_))
            ));
            assert!(matches!(
                document.read_document_chunk(later, 0, 1, |_| panic!(
                    "closed connection delivered content"
                )),
                Err(ExchangeError::InvalidDocumentRead)
            ));
            assert!(matches!(
                document.with_access(FILE, PROFILE, Operation::View, || ()),
                Err(ExchangeError::Closed)
            ));
            assert!(matches!(
                document.read_request(&mut buffer),
                Err(ExchangeError::Closed)
            ));
            unrelated
                .with_access(FILE, PROFILE, Operation::View, || ())
                .unwrap();
            // A new admission can use the slot even while the closed wrapper
            // remains in scope.
            let _replacement = authority
                .activate_shared_document(&ledger, approval)
                .unwrap();
            Ok::<_, ExchangeError>(identity)
        },
        |locator| {
            let (connection, assertion) = authenticate_client(locator, 3);
            let request = resources::Request {
                vault: RECIPIENT.vault,
                after: None,
            };
            let (connection, page) = connection
                .request_shared_resources(RequestId([1; 16]), request)
                .unwrap();
            assert_eq!(
                page.entries,
                [resources::Entry {
                    resource: FILE,
                    edit_granted: false
                }]
            );
            assert!(!page.more);
            let (connection, page) = connection
                .request_shared_resources(
                    RequestId([2; 16]),
                    resources::Request {
                        after: Some(FILE),
                        ..request
                    },
                )
                .unwrap();
            assert!(page.entries.is_empty());
            let mut connection = connection
                .request_shared_document(scope)
                .unwrap()
                .check_shared_document()
                .unwrap();
            connection.write_all(&[42]).unwrap();
            connection.flush().unwrap();
            drop(connection);
            assertion
        },
    );
    assert_eq!(verified.unwrap(), RECIPIENT);

    for (account, vault) in [
        ("S-1-5-21-101-102-103-9999", RECIPIENT.vault),
        (ACCOUNT, VaultId([21; 16])),
    ] {
        let endpoint = HostEndpoint::new(identity()).unwrap();
        let directory = Arc::clone(&directory);
        let (client, host) = run_exchange(
            move |socket| {
                endpoint
                    .accept(socket)
                    .unwrap()
                    .receive_shared_vault()?
                    .bind_recipient(&directory, account)
            },
            |locator| {
                trust
                    .connect(locator)
                    .unwrap()
                    .request_shared_vault(vault)?
                    .receive_recipient_challenge(RP, CREDENTIAL)
            },
        );
        assert!(matches!(host, Err(ExchangeError::WrongEnrollment)));
        assert!(matches!(client, Err(ExchangeError::Io(_))));
    }

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    assert_eq!(ledger.current(RECIPIENT.record_id).unwrap().counter, 3);
    let endpoint = HostEndpoint::new(identity()).unwrap();
    let (replay_confirmation, replay_result) = run_exchange(serve(endpoint, ledger), |locator| {
        let connection = connect_vault(locator);
        let challenge = connection
            .receive_recipient_challenge(RP, CREDENTIAL)
            .unwrap();
        challenge
            .submit(protocol::recipient::decode_assertion(&sent).unwrap())
            .unwrap()
            .confirm()
    });
    assert!(matches!(replay_confirmation, Err(ExchangeError::Io(_))));
    assert!(matches!(
        replay_result,
        Err(ExchangeError::Ledger(
            vault_service::auth::ledger::Error::Authentication
        ))
    ));

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    assert_eq!(ledger.current(RECIPIENT.record_id).unwrap().counter, 3);
    let endpoint = HostEndpoint::new(identity()).unwrap();
    let (result, host_result) = run_exchange(serve(endpoint, ledger), |locator| {
        connect_vault(locator).receive_recipient_challenge("other.example.invalid", CREDENTIAL)
    });
    assert!(matches!(result, Err(ExchangeError::WrongEnrollment)));
    assert!(matches!(host_result, Err(ExchangeError::Io(_))));

    for assertion in [
        None,
        Some(protocol::recipient::Assertion {
            credential: b"other-credential",
            ..protocol::recipient::decode_assertion(&sent).unwrap()
        }),
    ] {
        let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
        let endpoint = HostEndpoint::new(identity()).unwrap();
        let ((), interrupted) = run_exchange(serve(endpoint, ledger), |locator| {
            let challenge = connect_vault(locator)
                .receive_recipient_challenge(RP, CREDENTIAL)
                .unwrap();
            if let Some(assertion) = assertion {
                assert!(matches!(
                    challenge.submit(assertion),
                    Err(ExchangeError::WrongEnrollment)
                ));
            }
        });
        assert!(matches!(interrupted, Err(ExchangeError::Io(_))));
    }
    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    assert_eq!(ledger.current(RECIPIENT.record_id).unwrap().counter, 3);
    drop(ledger);

    for (counter, requested) in [
        protocol::document::Open {
            vault: VaultId([21; 16]),
            ..scope
        },
        protocol::document::Open {
            resource: ResourceId([22; 16]),
            ..scope
        },
        protocol::document::Open {
            profile: ProfileId([23; 16]),
            ..scope
        },
        protocol::document::Open {
            mode: Mode::Edit,
            ..scope
        },
    ]
    .into_iter()
    .enumerate()
    {
        let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
        let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
        let (client, host) = run_exchange(
            move |socket| {
                let (authenticated, ledger) = authenticate(socket)?;
                let authority = coordinator();
                authenticated
                    .receive_document_request()?
                    .activate_document(&authority, &ledger, approval(&authority))
                    .map(drop)
            },
            |locator| {
                authenticate_client(locator, 4 + counter as u32)
                    .0
                    .request_shared_document(requested)
                    .and_then(|connection| connection.check_shared_document())
            },
        );
        assert!(matches!(host, Err(ExchangeError::WrongDocumentScope)));
        assert!(client.is_err());
    }

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (status, host_status) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            let authority = coordinator();
            let mut document = authenticated
                .receive_document_request()?
                .activate_document(&authority, &ledger, approval(&authority))?;
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            authority
                .revoke_for_credential(
                    RECIPIENT.vault,
                    RECIPIENT.record_id,
                    vault_service::sessions::RevokeReason::KeyRemoved,
                )
                .unwrap();
            let status = document.serve_status()?;
            assert!(matches!(
                document.serve_status(),
                Err(ExchangeError::Closed)
            ));
            Ok::<_, ExchangeError>(status)
        },
        |locator| {
            let mut client = authenticate_client(locator, 8)
                .0
                .open_shared_document(scope)?;
            let result = client.refresh();
            assert_eq!(client.deadline(), None);
            assert!(matches!(
                client.require_current(),
                Err(ExchangeError::Closed)
            ));
            result
        },
    );
    assert!(matches!(status, Err(ExchangeError::Closed)));
    assert_eq!(host_status.unwrap(), protocol::lease::Status::Locked);

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (expired, wait_for_expiry) = mpsc::sync_channel(1);
    let (recipient_status, host_status) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            let authority = coordinator();
            let approval = approval(&authority);
            let other = authority
                .activate_shared_document(&ledger, approval)
                .unwrap();
            let mut document = authenticated
                .receive_document_request()?
                .activate_document(&authority, &ledger, approval)?;
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);

            // No socket read runs during the idle interval. The coordinator
            // must expire the lease even while the peer keeps TLS open.
            thread::sleep(Duration::from_millis(protocol::lease::IDLE_TIMEOUT_MS + 20));
            assert!(matches!(
                document.with_access(FILE, PROFILE, Operation::View, || panic!("expired lease")),
                Err(ExchangeError::Authority(coordinator::Error::Denied(
                    Denied::Inactive
                )))
            ));
            other
                .with_access(FILE, PROFILE, Operation::View, || ())
                .unwrap();
            let _replacement = authority
                .activate_shared_document(&ledger, approval)
                .unwrap();
            expired.send(()).unwrap();
            document.serve_status()
        },
        |locator| {
            let connection = authenticate_client(locator, 9)
                .0
                .request_shared_document(scope)?
                .check_shared_document()?;
            wait_for_expiry
                .recv_timeout(Duration::from_secs(12))
                .unwrap();
            connection.check_shared_document()
        },
    );
    assert!(matches!(recipient_status, Err(ExchangeError::Closed)));
    assert_eq!(host_status.unwrap(), protocol::lease::Status::Locked);

    let begin_local = |local: &Coordinator| {
        let execution = ExecutionIdentity {
            principal: RECIPIENT.principal,
            profile: PROFILE,
            process_instance: [31; 16],
            logon: 17,
            windows_session: 18,
        };
        let intent = ApprovalIntent::for_editor(
            Open {
                id: RequestId([32; 16]),
                vault: scope.vault,
                resource: scope.resource,
                mode: scope.mode,
            },
            execution,
            [33; 16],
            PresenceProfile::ConnectionMonitored,
            u64::MAX,
        );
        let pending = local
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        (execution, intent, pending)
    };
    let activate_local =
        |local: &Coordinator, execution, intent: ApprovalIntent, pending: AuthenticationAttempt| {
            local
                .activate(
                    pending.session,
                    AuthenticationEvidence {
                        challenge: pending.challenge,
                        credential: intent.credential,
                        execution,
                        presence_profile: intent.presence_profile,
                        presence_valid_until: u64::MAX,
                    },
                )
                .unwrap();
            DocumentTarget {
                session: pending.session,
                vault: scope.vault,
                resource: scope.resource,
            }
        };

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (client_stopped, wait_for_client) = mpsc::sync_channel(1);
    let ((), host_result) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            let authority = coordinator();
            let mut document = authenticated
                .receive_document_request()?
                .activate_document(&authority, &ledger, approval(&authority))?;
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            let mut query = [0; protocol::lease::FRAME_BYTES];
            document.read_request(&mut query)?;
            assert_eq!(query, protocol::lease::STATUS_REQUEST);
            // Keep TLS open without a status response until the recipient
            // has independently locked and discarded the connection.
            wait_for_client
                .recv_timeout(Duration::from_secs(12))
                .unwrap();
            assert!(matches!(
                document.read_request(&mut query),
                Err(ExchangeError::Io(_))
            ));
            Ok::<_, ExchangeError>(())
        },
        |locator| {
            let mut client = authenticate_client(locator, 10)
                .0
                .open_shared_document(scope)
                .unwrap();
            let initial = client.deadline().unwrap();
            assert!(client.require_current().is_ok());
            let local = coordinator();
            let (execution, intent, pending) = begin_local(&local);
            client
                .bind_local_session(&local, pending.session, execution)
                .unwrap();
            let target = activate_local(&local, execution, intent, pending);
            local.authorize_view(execution, target).unwrap();
            client.refresh().unwrap();
            let refreshed = client.deadline().unwrap();
            assert!(refreshed > initial);
            thread::sleep(Duration::from_millis(protocol::lease::IDLE_TIMEOUT_MS / 2));
            assert!(matches!(client.refresh(), Err(ExchangeError::Io(_))));
            assert!(Instant::now() < refreshed + Duration::from_secs(1));
            assert_eq!(client.deadline(), None);
            assert!(local.authorize_view(execution, target).is_err());
            assert_eq!(
                local.pending_cleanup().unwrap(),
                [(target.session, RevokeReason::SharedHostUnavailable)]
            );
            assert!(matches!(
                client.require_current(),
                Err(ExchangeError::Closed)
            ));
            assert!(matches!(client.refresh(), Err(ExchangeError::Closed)));
            client_stopped.send(()).unwrap();
        },
    );
    host_result.unwrap();

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (waiting, wait_for_heartbeat) = mpsc::sync_channel(1);
    let ((), host_result) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            let authority = coordinator();
            let mut document = authenticated
                .receive_document_request()?
                .activate_document(&authority, &ledger, approval(&authority))?;
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
            let mut query = [0; protocol::lease::FRAME_BYTES];
            document.read_request(&mut query)?;
            assert_eq!(query, protocol::lease::STATUS_REQUEST);
            waiting.send(()).unwrap();
            assert!(matches!(
                document.read_request(&mut query),
                Err(ExchangeError::Io(_))
            ));
            assert!(matches!(
                document.with_access(FILE, PROFILE, Operation::View, || ()),
                Err(ExchangeError::Closed)
            ));
            Ok::<_, ExchangeError>(())
        },
        |locator| {
            let client = authenticate_client(locator, 11)
                .0
                .open_shared_document(scope)
                .unwrap();
            let initial = client.deadline().unwrap();
            let local = coordinator();
            let (execution, intent, pending) = begin_local(&local);
            let monitor = client
                .monitor_local_session(&local, pending.session, execution)
                .unwrap();
            let target = activate_local(&local, execution, intent, pending);
            wait_for_heartbeat
                .recv_timeout(Duration::from_secs(12))
                .unwrap();
            assert!(monitor.deadline().unwrap() > initial);
            local.authorize_view(execution, target).unwrap();
            assert!(!monitor.is_finished());
            monitor.close();
            assert!(monitor.deadline().is_none());
            assert!(local.authorize_view(execution, target).is_err());
            assert_eq!(
                local.pending_cleanup().unwrap(),
                [(target.session, RevokeReason::SharedHostUnavailable)]
            );
            let stopped_by = Instant::now() + Duration::from_secs(2);
            while !monitor.is_finished() {
                assert!(Instant::now() < stopped_by);
                thread::sleep(Duration::from_millis(10));
            }
        },
    );
    host_result.unwrap();

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (client, host) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            authenticated
                .serve_resource_page(&coordinator(), &ledger)
                .map(drop)
        },
        |locator| {
            authenticate_client(locator, 12).0.request_shared_resources(
                RequestId([3; 16]),
                resources::Request {
                    vault: VaultId([99; 16]),
                    after: None,
                },
            )
        },
    );
    assert!(matches!(
        client,
        Err(ExchangeError::ResourceRefused(Refusal::Denied))
    ));
    assert!(matches!(
        host,
        Err(ExchangeError::ResourceRefused(Refusal::Denied))
    ));

    let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
    let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
    let (closed, host) = run_exchange(
        move |socket| {
            let (authenticated, ledger) = authenticate(socket)?;
            authenticated
                .receive_document_selection(&coordinator(), &ledger)
                .map(drop)
        },
        |locator| {
            let mut connection = authenticate_client(locator, 13).0;
            let request = resources::Request {
                vault: RECIPIENT.vault,
                after: None,
            };
            let local = request.encode(RequestId([4; 16]));
            connection
                .write_all(&local[..protocol::document::REQUEST_HEADER_BYTES])
                .unwrap();
            connection.flush().unwrap();
            matches!(connection.read(&mut [0; 1]), Ok(0) | Err(_))
        },
    );
    assert!(closed);
    assert!(matches!(
        host,
        Err(ExchangeError::UnexpectedRecipientRequest)
    ));

    let local_caller = ExecutionIdentity {
        principal: RECIPIENT.principal,
        logon: 1,
        windows_session: 2,
        process_instance: [3; 16],
        profile: PROFILE,
    };
    let broker_key = SigningKey::from_slice(&[31; 32]).unwrap();
    let wrong_key = SigningKey::from_slice(&[32; 32]).unwrap();
    let reader_pins = protocol::reader_evidence::ReaderPins {
        broker_image: [1; 32],
        reader_image: [2; 32],
        publisher: [3; 32],
    };
    let mut prior = None;
    for counter in 14..=24 {
        let ledger = Ledger::open(&ledger_path, ledger_key()).unwrap();
        let authenticate = serve(HostEndpoint::new(identity()).unwrap(), ledger);
        let recipient = if counter == 18 {
            RecipientIdentity {
                key_id: [35; 16],
                ..RECIPIENT
            }
        } else {
            RECIPIENT
        };
        let host_trust = SharedBrokerTrust {
            recipient,
            profile: if counter == 17 {
                ProfileId([33; 16])
            } else {
                PROFILE
            },
            key: *broker_key.verifying_key(),
        };
        let mut configured = SharedRecipientDirectory::from_policy(
            &BTreeMap::from([(ACCOUNT.into(), RECIPIENT.principal)]),
            &BTreeMap::from([((RECIPIENT.principal, RECIPIENT.vault), RECIPIENT.record_id)]),
            [(ACCOUNT.into(), RECIPIENT.vault)],
        )
        .unwrap();
        configured
            .pin_broker(
                ACCOUNT,
                host_trust,
                &BTreeSet::from([(RECIPIENT.vault, FILE)]),
                false,
            )
            .unwrap();
        let host_key = Arc::clone(&key);
        let store_path = store_path.clone();
        let (result, host_result) = run_exchange(
            move |socket| {
                let (authenticated, ledger) = authenticate(socket)?;
                let authority = coordinator();
                let selected = authenticated.receive_document_selection(&authority, &ledger)?;
                let verified = selected.verify_configured_recipient_broker(&configured)?;
                if counter == 22 {
                    drop(verified);
                    return Ok(());
                }
                if counter >= 23 {
                    let mut document = verified
                        .verify_reader_evidence(reader_pins)?
                        .activate_document(&authority, &ledger, approval(&authority))?;
                    assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
                    assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
                    document.with_access(FILE, PROFILE, Operation::View, || ())?;
                    thread::sleep(Duration::from_millis(2_100));
                    assert!(matches!(
                        document.with_access(FILE, PROFILE, Operation::View, || ()),
                        Err(ExchangeError::Authority(coordinator::Error::Denied(
                            Denied::Inactive
                        )))
                    ));
                    return Ok(());
                }
                let mut document =
                    verified.activate_document(&authority, &ledger, approval(&authority))?;
                assert!(document.has_verified_broker());
                assert_eq!(document.serve_status()?, protocol::lease::Status::Active);
                if counter == 19 {
                    authority
                        .revoke_for_credential(
                            RECIPIENT.vault,
                            RECIPIENT.record_id,
                            RevokeReason::KeyRemoved,
                        )
                        .unwrap();
                }
                let store = Store::open(&store_path, collection).unwrap();
                document.serve_broker_document_read(&ledger, &store, &host_key)
            },
            |locator| {
                let local = coordinator();
                let begin = || {
                    local
                        .begin_authentication(
                            u64::MAX,
                            ApprovalIntent::for_editor(
                                Open {
                                    id: RequestId([45; 16]),
                                    vault: scope.vault,
                                    resource: scope.resource,
                                    mode: scope.mode,
                                },
                                local_caller,
                                RECIPIENT.record_id,
                                PresenceProfile::ConnectionMonitored,
                                u64::MAX,
                            ),
                        )
                        .unwrap()
                };
                let attempt = begin();
                let connection = authenticate_client(locator, counter).0;
                let sign = |message: &[u8]| {
                    let signature: Signature = match counter {
                        14 | 19 | 20 | 22 => broker_key.sign(message),
                        15 => wrong_key.sign(message),
                        16 => return Ok(prior.unwrap()),
                        _ => panic!("unapproved broker request reached signer"),
                    };
                    let bytes = signature.to_bytes().into();
                    if counter == 14 {
                        prior = Some(bytes);
                    }
                    Ok(bytes)
                };
                let mut client = if (15..=18).contains(&counter) || counter == 20 {
                    let mut client = connection.open_broker_shared_document(
                        &local,
                        attempt,
                        local_caller,
                        RECIPIENT,
                        scope,
                        sign,
                    )?;
                    let other = begin();
                    assert!(matches!(
                        client.bind_local_session(&local, other.session, local_caller),
                        Err(ExchangeError::WrongDocumentScope)
                    ));
                    client.bind_local_session(&local, attempt.session, local_caller)?;
                    client
                } else {
                    use vault_protocol::prompt::{self, Assertion, Binding, Reply};

                    let mut ledger =
                        Ledger::create(&fixtures.join(format!("local-{counter}.db")), ledger_key())
                            .unwrap();
                    ledger
                        .insert(
                            EnrollmentRecord::new(
                                RECIPIENT,
                                RP,
                                CREDENTIAL,
                                signer
                                    .verifying_key()
                                    .to_sec1_point(false)
                                    .as_bytes()
                                    .try_into()
                                    .unwrap(),
                                [6; 32],
                            )
                            .unwrap(),
                        )
                        .unwrap();
                    let enrollment = ledger.current(RECIPIENT.record_id).unwrap();
                    let request = enrollment.request(attempt.challenge).unwrap();
                    let mut data = Sha256::digest(RP).to_vec();
                    data.push(0x05);
                    data.extend(1_u32.to_be_bytes());
                    let mut signed = data.clone();
                    signed.extend(Sha256::digest(request.client_data()));
                    let signature: Signature = signer.sign(&signed);
                    let signature = signature.to_der();
                    let binding = Binding {
                        id: RequestId([46; 16]),
                        session: attempt.session,
                        challenge: attempt.challenge,
                    };
                    let mut frame = Zeroizing::new(vec![0; prompt::MAX_REPLY_BYTES]);
                    let used = prompt::encode_reply(
                        binding,
                        Reply::Assertion(Assertion {
                            credential: CREDENTIAL,
                            authenticator_data: &data,
                            signature: signature.as_bytes(),
                            prf: &[15; 32],
                        }),
                        &mut frame,
                    )
                    .unwrap();
                    let assertion = verify_capture(&enrollment, binding, &frame[..used])
                        .unwrap()
                        .unwrap();
                    let prepared = PreparedLocalSharedView::verify(
                        &local,
                        attempt,
                        local_caller,
                        scope,
                        &mut ledger,
                        assertion,
                        Observation {
                            session: attempt.session,
                            recipient: RECIPIENT,
                            profile: PresenceProfile::ConnectionMonitored,
                            valid_until: if counter == 21 { 0 } else { u64::MAX },
                        },
                    );
                    if counter == 21 {
                        assert!(matches!(prepared, Err(ExchangeError::Authority(_))));
                        assert_eq!(ledger.current(RECIPIENT.record_id).unwrap().counter, 0);
                        return Err(ExchangeError::Closed);
                    }
                    assert_eq!(ledger.current(RECIPIENT.record_id).unwrap().counter, 1);
                    let name = Name::new("synthetic document").unwrap();
                    let attached = if counter >= 23 {
                        let pins = if counter == 24 {
                            protocol::reader_evidence::ReaderPins {
                                reader_image: [4; 32],
                                ..reader_pins
                            }
                        } else {
                            reader_pins
                        };
                        prepared?.open_with_reader_evidence(
                            &local,
                            connection,
                            name,
                            pins,
                            |message| {
                                let signature: Signature = broker_key.sign(message);
                                Ok(signature.to_bytes().into())
                            },
                        )?
                    } else {
                        prepared?.open(&local, connection, name, sign)?
                    };
                    assert_eq!(attached.binding(), (attempt.session, local_caller));
                    attached.activate(&local)?.1
                };
                if counter == 23 {
                    let mut client = client;
                    let deadline = client.deadline().unwrap();
                    assert!(deadline <= Instant::now() + Duration::from_secs(2));
                    client.refresh()?;
                    assert_eq!(client.deadline(), Some(deadline));
                    thread::sleep(Duration::from_millis(2_100));
                    assert!(matches!(client.refresh(), Err(ExchangeError::Closed)));
                    return Ok(());
                }
                client.receive_broker_document(&local, |metadata, bytes| {
                    assert_eq!(counter, 14, "refused transfer reached broker staging");
                    assert_eq!(
                        metadata,
                        SharedRead {
                            version: later,
                            length: later_length as u32
                        }
                    );
                    assert_eq!(bytes, vec![0x3a; later_length]);
                    Ok(())
                })?;
                let monitor =
                    client.monitor_local_session(&local, attempt.session, local_caller)?;
                assert!(monitor.deadline().is_some());
                Ok::<_, ExchangeError>(())
            },
        );
        if counter == 14 || counter == 23 {
            result.unwrap();
            host_result.unwrap();
        } else if counter == 22 {
            assert!(matches!(result, Err(ExchangeError::Io(_))));
            host_result.unwrap();
        } else if (19..=21).contains(&counter) {
            assert!(result.is_err());
            assert!(host_result.is_err());
        } else {
            assert!(result.is_err());
            assert!(matches!(
                host_result,
                Err(ExchangeError::InvalidBrokerProof)
            ));
        }
    }

    let endpoint = HostEndpoint::new(identity()).unwrap();
    let (confirmation, ()) = run_exchange(
        move |socket| {
            use protocol::recipient::{self, HEADER_BYTES, Message};
            let mut connection = endpoint.accept(socket).unwrap();
            let challenge = recipient::Challenge {
                challenge: [8; 32],
                rp_id: RP,
                credential: CREDENTIAL,
            };
            connection.write_all(&challenge.encode().unwrap()).unwrap();
            connection.flush().unwrap();
            let mut header = [0; HEADER_BYTES];
            connection.read_exact(&mut header).unwrap();
            let length = recipient::body_length(Message::Assertion, &header).unwrap();
            connection.read_exact(&mut vec![0; length]).unwrap();
            connection
                .write_all(&recipient::encode_verified([9; 32]))
                .unwrap();
            connection.flush().unwrap();
        },
        |locator| {
            trust
                .connect(locator)
                .unwrap()
                .receive_recipient_challenge(RP, CREDENTIAL)
                .unwrap()
                .submit(protocol::recipient::decode_assertion(&sent).unwrap())
                .unwrap()
                .confirm()
        },
    );
    assert!(matches!(confirmation, Err(ExchangeError::WrongChallenge)));
}
