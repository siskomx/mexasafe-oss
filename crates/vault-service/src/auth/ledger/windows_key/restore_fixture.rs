//! Generate and recover one coordinated vault across Windows installations.

use std::path::Path;

use p256::ecdsa::SigningKey;
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{
            CollectionIdentity, CollectionKey, RecipientIdentity, RecipientKind,
            recovery::{PackageKey, UnlockedPackage},
        },
        manifest::{Entry, ManifestId, Name},
        sqlite::Store,
    },
};
use vault_protocol::{ResourceId, VaultId, VersionId};

use super::{Ledger, LedgerKey, Zeroizing, create_service_directory, fs, open, windows};
use crate::auth::ledger::{
    CollectionRecoveryRecord, EnrollmentRecord, Error,
    vault_backup::{self, Checkpoint, CollectionSource, RestoreReview},
};

const VAULT: VaultId = VaultId([21; 16]);
const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VAULT,
    collection: [22; 16],
    key_id: [23; 16],
};
const RECORD: [u8; 16] = [24; 16];
const REVISIONS: [&[u8]; 2] = [
    b"coordinated restore retained revision",
    b"coordinated restore published revision",
];

fn recipient(kind: RecipientKind, tag: u8) -> RecipientIdentity {
    RecipientIdentity {
        vault: VAULT,
        kind,
        principal: PrincipalId([tag; 16]),
        record_id: [tag; 16],
        key_id: [tag; 16],
    }
}

fn package(root: &Path, name: &str, tag: u8, create: bool) -> UnlockedPackage {
    let package = root.join(format!("{name}.mxrec"));
    let material = root.join(format!("{name}.unlock"));
    let identity = recipient(RecipientKind::Recovery, tag);
    if create {
        let key = PackageKey::generate().unwrap();
        fs::write(&package, key.create(identity).unwrap()).unwrap();
        fs::write(&material, key.material_for_offline_custody()).unwrap();
    }
    let bytes = fs::read(material).unwrap().try_into().unwrap();
    PackageKey::from_offline_material(Zeroizing::new(bytes))
        .unlock(identity, &fs::read(package).unwrap())
        .unwrap()
}

#[test]
#[ignore = "requires two disposable Windows installations and synthetic backup transfer"]
fn coordinated_restore_fixture() {
    match std::env::var("MEXASAFE_COORDINATED_RESTORE_MODE").as_deref() {
        Ok("backup") => generate(Path::new(r"C:\MexasafeTest\step4d-coordinated-restore")),
        Ok("backup-installed") => generate(Path::new(r"C:\MexasafeTest\step4d-installed-restore")),
        Ok("restore") => restore(Path::new(r"C:\MexasafeCoordinatedRestore")),
        _ => panic!("specify the coordinated restore fixture mode"),
    }
}

fn generate(root: &Path) {
    let source = root.join("endpoint");
    fs::create_dir(&source).unwrap();
    let mut ledger = Ledger::create(
        &source.join("enrollment.db"),
        LedgerKey::from_protected_storage(VAULT, Zeroizing::new([25; 32])),
    )
    .unwrap();
    let public = SigningKey::from_slice(&[26; 32]).unwrap();
    let enrollment = EnrollmentRecord::new(
        recipient(RecipientKind::Credential, RECORD[0]),
        "mexasafe.example",
        b"coordinated restore synthetic credential",
        public
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .unwrap(),
        [27; 32],
    )
    .unwrap();
    ledger.insert(enrollment).unwrap();
    assert!(ledger.current(RECORD).is_ok());
    let transfer = root.join("input");
    let recovery_package = package(&transfer, "collection", 28, true);
    let recovery = recovery_package.recipient_key();
    let key = CollectionKey::generate(COLLECTION).unwrap();
    ledger
        .initialize_collection_recovery(
            COLLECTION,
            CollectionRecoveryRecord {
                recipient: recovery.identity(),
                envelope: recovery.wrap_collection(&key).unwrap(),
            },
            None,
        )
        .unwrap();
    let mut store = Store::create(&source.join("vault.db"), COLLECTION).unwrap();
    let mut previous = None;
    for (index, contents) in REVISIONS.into_iter().enumerate() {
        let tag = index as u8 + 1;
        let manifest = ManifestId {
            directory: [29; 16],
            revision: [tag; 16],
        };
        let object = store
            .stage_object(
                &key,
                ResourceId([30; 16]),
                VersionId([tag; 16]),
                contents.len() as u64,
                contents,
            )
            .unwrap();
        store
            .stage_directory(
                &key,
                manifest,
                &[Entry {
                    name: Name::new("synthetic.txt").unwrap(),
                    target: object,
                }],
            )
            .unwrap();
        previous = Some(
            store
                .publish(store.prepare(&key, previous, manifest).unwrap())
                .unwrap(),
        );
    }
    let custodian = package(&transfer, "custodian", 31, true);
    let checkpoint = ledger
        .backup_vault(
            &transfer.join("backup"),
            custodian.recipient_key(),
            &[CollectionSource {
                store: &store,
                recovery,
            }],
        )
        .unwrap();
    fs::write(transfer.join("checkpoint.bin"), checkpoint.0).unwrap();
    println!("Coordinated archive produced for the active credential and collection head 2");
}

fn restore(root: &Path) {
    let input = root.join("input");
    assert!(!input.join("endpoint").exists());
    let checkpoint = Checkpoint(
        fs::read(input.join("checkpoint.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let owner = windows::service_user_sid().unwrap();
    let parent = root.join("protected-stage");
    drop(create_service_directory(&parent, &owner).unwrap());
    let destination = parent.join("restored");
    let custodian = package(&input, "custodian", 31, false);
    let recovery_package = package(&input, "collection", 28, false);
    let recovery = recovery_package.recipient_key();
    let find_recovery = |identity| (identity == COLLECTION).then_some(recovery);
    let review = RestoreReview::new(checkpoint);
    vault_backup::stage_restore_for_service(
        &input.join("backup"),
        &destination,
        VAULT,
        custodian.recipient_key(),
        &review,
        find_recovery,
    )
    .unwrap();
    let ledger = open(&destination.join("ledger"), VAULT).unwrap();
    assert!(matches!(ledger.current(RECORD), Err(Error::Revoked)));
    assert_eq!(
        ledger
            .completed_restore_collections(&destination, &review, &[])
            .unwrap(),
        [COLLECTION]
    );
    let binding = ledger.collection_recovery(COLLECTION).unwrap().unwrap();
    let key = recovery
        .unwrap_collection(COLLECTION, &binding.envelope)
        .unwrap();
    let collection = vault_backup::collection_path(&destination, COLLECTION);
    let mut store = Store::open(&collection.join("vault.db"), COLLECTION).unwrap();
    let head = store.head(&key).unwrap().unwrap();
    assert_eq!(head.sequence, 2);
    store.verify_checkpoint(&key, head).unwrap();
    for (index, contents) in REVISIONS.into_iter().enumerate() {
        let head = store.head_at(&key, index as u64 + 1).unwrap();
        let directory = store.read_directory(&key, head.root).unwrap();
        assert_eq!(directory.len(), 1);
        let mut restored = Vec::new();
        store
            .read_object(&key, &directory[0].target, &mut restored)
            .unwrap();
        assert_eq!(restored, contents);
    }
    println!(
        "Authenticated the restored receipt, destination DPAPI ledger, locked credential, and both collection revisions"
    );
}
