//! Exercise the production receipt gate with a separate Windows SMB client.

use std::{fs, sync::Arc};

use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    manifest::{Entry, ManifestId, Name},
    sqlite::{Error, Store},
};
use vault_protocol::{ResourceId, VaultId, VersionId};

use super::*;

#[test]
#[ignore = "requires an isolated Sandbox endpoint and separate Windows backup client"]
fn smb_receipt_gates_endpoint_publication() {
    assert_eq!(std::env::var("USERNAME").unwrap(), "MexasafeSmbSvc");
    let root = Path::new(r"C:\MexasafeSmbEndpoint");
    let reader = std::env::var("MEXASAFE_SMB_READER").unwrap();
    let signer =
        crate::installed_policy::hex_bytes::<33>(&std::env::var("MEXASAFE_SMB_SIGNER").unwrap())
            .unwrap();
    let owner = service_user_sid().unwrap();
    drop(create_service_directory(root, &owner).unwrap());
    let collection = CollectionIdentity {
        vault: VaultId([51; 16]),
        collection: [52; 16],
        key_id: [53; 16],
    };
    let key = CollectionKey::generate(collection).unwrap();
    let mut store = Store::create(&root.join("endpoint.db"), collection).unwrap();
    for tag in 1..=3 {
        let bytes = format!("Synthetic SMB revision {tag}");
        let target = store
            .stage_object(
                &key,
                ResourceId([54; 16]),
                VersionId([tag; 16]),
                bytes.len() as u64,
                bytes.as_bytes(),
            )
            .unwrap();
        store
            .stage_directory(
                &key,
                revision(tag),
                &[Entry {
                    name: Name::new("synthetic.txt").unwrap(),
                    target,
                }],
            )
            .unwrap();
    }
    let first = store
        .publish(store.prepare(&key, None, revision(1)).unwrap())
        .unwrap();
    let queue = root.join("queue");
    let signer = VerifyingKey::from_sec1_bytes(&signer).unwrap();
    let endpoint = |wait| {
        Arc::new(EndpointReplica {
            queue: queue.clone(),
            owner: owner.clone(),
            reader: reader.clone(),
            signer,
            wait,
        })
    };
    store = store.with_replication(endpoint(Duration::from_secs(240)));
    let second = store.prepare(&key, Some(first), revision(2)).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(first));
    let second = store.publish(second).unwrap();
    assert_eq!(second.sequence, 2);
    store.verify_checkpoint(&key, second).unwrap();
    store = store.with_replication(endpoint(Duration::from_secs(4)));
    let disconnected = store.prepare(&key, Some(second), revision(3));
    assert!(
        matches!(&disconnected, Err(Error::Io(error)) if error.kind() == io::ErrorKind::TimedOut),
        "the unacknowledged revision must time out"
    );
    assert_eq!(store.head(&key).unwrap(), Some(second));
    assert_eq!(fs::read_dir(queue).unwrap().count(), 0);
    println!("The SMB receipt allowed head 2, and an unacknowledged head 3 timed out");
}

fn revision(tag: u8) -> ManifestId {
    ManifestId {
        directory: [55; 16],
        revision: [tag; 16],
    }
}
