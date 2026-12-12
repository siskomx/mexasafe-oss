use std::io;

use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{
            CollectionIdentity, CollectionKey, ENVELOPE_BYTES, Error, RecipientIdentity,
            RecipientKey, RecipientKind, RecoverySecret,
            recovery::{PACKAGE_BYTES, PackageKey},
        },
        object::{self, ObjectIdentity, VersionId},
    },
};
use vault_protocol::{ResourceId, VaultId};
use zeroize::Zeroizing;

const VAULT: VaultId = VaultId([1; 16]);
const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VAULT,
    collection: [2; 16],
    key_id: [3; 16],
};
const OBJECT: ObjectIdentity = ObjectIdentity {
    vault: VAULT,
    object: ResourceId([4; 16]),
    version: VersionId([5; 16]),
};
const RECIPIENT: RecipientIdentity = RecipientIdentity {
    vault: VAULT,
    kind: RecipientKind::Credential,
    principal: PrincipalId([6; 16]),
    record_id: [7; 16],
    key_id: [8; 16],
};

fn recipient(identity: RecipientIdentity) -> RecipientKey {
    match identity.kind {
        RecipientKind::Credential => {
            RecipientKey::from_verified_prf(identity, Zeroizing::new([9; 32])).unwrap()
        }
        RecipientKind::Recovery => RecoverySecret::from_offline_package(Zeroizing::new([9; 32]))
            .recipient_key(identity)
            .unwrap(),
    }
}

#[test]
fn offline_package_binds_separate_unlock_material_and_the_recovery_identity() {
    let identity = RecipientIdentity {
        kind: RecipientKind::Recovery,
        ..RECIPIENT
    };
    let unlock = PackageKey::generate().unwrap();
    let package = unlock.create(identity).unwrap();
    let initial = unlock.unlock(identity, &package).unwrap();
    let collection = CollectionKey::generate(COLLECTION).unwrap();
    let envelope = initial
        .recipient_key()
        .wrap_collection(&collection)
        .unwrap();
    let other_package = unlock.create(identity).unwrap();
    let other = unlock.unlock(identity, &other_package).unwrap();
    assert!(matches!(
        other
            .recipient_key()
            .unwrap_collection(COLLECTION, &envelope),
        Err(Error::Authentication)
    ));
    for mismatch in [
        RecipientIdentity {
            vault: VaultId([20; 16]),
            ..identity
        },
        RecipientIdentity {
            principal: PrincipalId([21; 16]),
            ..identity
        },
        RecipientIdentity {
            record_id: [22; 16],
            ..identity
        },
        RecipientIdentity {
            key_id: [23; 16],
            ..identity
        },
    ] {
        assert!(matches!(
            unlock.unlock(mismatch, &package),
            Err(Error::Authentication)
        ));
    }
    assert!(matches!(
        unlock.unlock(RECIPIENT, &package),
        Err(Error::WrongRecipientKind)
    ));
    assert!(matches!(
        unlock.create(RECIPIENT),
        Err(Error::WrongRecipientKind)
    ));

    let separate = Zeroizing::new(*unlock.material_for_offline_custody());
    drop(unlock);
    let wrong_unlock = PackageKey::generate().unwrap();
    assert!(matches!(
        wrong_unlock.unlock(identity, &package),
        Err(Error::Authentication)
    ));
    let restored = PackageKey::from_offline_material(separate);
    let recovered = restored.unlock(identity, &package).unwrap();
    assert!(
        recovered
            .recipient_key()
            .unwrap_collection(COLLECTION, &envelope)
            .is_ok()
    );

    assert!(matches!(
        restored.unlock(identity, &package[..PACKAGE_BYTES - 1]),
        Err(Error::InvalidEnvelope)
    ));
    let mut padded = package.to_vec();
    padded.push(0);
    assert!(matches!(
        restored.unlock(identity, &padded),
        Err(Error::InvalidEnvelope)
    ));
    for index in [6, 8, 32, PACKAGE_BYTES - 1] {
        let mut corrupted = package;
        corrupted[index] ^= 1;
        assert!(restored.unlock(identity, &corrupted).is_err());
    }
}

#[test]
fn each_recipient_envelope_recovers_the_data_key_without_the_original_sealer() {
    let mut ciphertext = Vec::new();
    let plaintext = b"synthetic";
    let length = plaintext.len() as u64;
    let version_key = object::seal(OBJECT, length, plaintext.as_slice(), &mut ciphertext).unwrap();
    let collection_key = CollectionKey::generate(COLLECTION).unwrap();
    let version_envelope = collection_key.wrap_version(OBJECT, &version_key).unwrap();
    drop(version_key);

    let user = recipient(RECIPIENT);
    let recovery = RecoverySecret::generate()
        .unwrap()
        .recipient_key(RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [10; 16],
            ..RECIPIENT
        })
        .unwrap();
    let user_envelope = user.wrap_collection(&collection_key).unwrap();
    let recovery_envelope = recovery.wrap_collection(&collection_key).unwrap();
    drop(collection_key);

    for (key, envelope) in [(&user, user_envelope), (&recovery, recovery_envelope)] {
        let collection_key = key.unwrap_collection(COLLECTION, &envelope).unwrap();
        let version_key = collection_key
            .unwrap_version(OBJECT, &version_envelope)
            .unwrap();
        let mut opened = Vec::new();
        object::open(
            OBJECT,
            length,
            &version_key,
            ciphertext.as_slice(),
            &mut opened,
        )
        .unwrap();
        assert_eq!(opened, plaintext);
    }
}

#[test]
fn recipient_and_collection_context_cannot_be_substituted() {
    let key = CollectionKey::generate(COLLECTION).unwrap();
    let user = recipient(RECIPIENT);
    let envelope = user.wrap_collection(&key).unwrap();
    for identity in [
        RecipientIdentity {
            kind: RecipientKind::Recovery,
            ..RECIPIENT
        },
        RecipientIdentity {
            principal: PrincipalId([99; 16]),
            ..RECIPIENT
        },
        RecipientIdentity {
            record_id: [99; 16],
            ..RECIPIENT
        },
        RecipientIdentity {
            key_id: [99; 16],
            ..RECIPIENT
        },
    ] {
        assert!(matches!(
            recipient(identity).unwrap_collection(COLLECTION, &envelope),
            Err(Error::Authentication)
        ));
    }
    for identity in [
        CollectionIdentity {
            collection: [99; 16],
            ..COLLECTION
        },
        CollectionIdentity {
            key_id: [99; 16],
            ..COLLECTION
        },
    ] {
        assert!(matches!(
            user.unwrap_collection(identity, &envelope),
            Err(Error::Authentication)
        ));
    }
    let vault = VaultId([99; 16]);
    let cross_vault = CollectionIdentity {
        vault,
        ..COLLECTION
    };
    assert!(matches!(
        user.unwrap_collection(cross_vault, &envelope),
        Err(Error::WrongVault)
    ));
    assert!(matches!(
        recipient(RecipientIdentity { vault, ..RECIPIENT })
            .unwrap_collection(cross_vault, &envelope),
        Err(Error::Authentication)
    ));
}

#[test]
fn version_wraps_use_fresh_nonces_and_reject_substitution_and_corruption() {
    let dek = object::seal(OBJECT, 0, io::empty(), io::sink()).unwrap();
    let collection = CollectionKey::generate(COLLECTION).unwrap();
    let envelope = collection.wrap_version(OBJECT, &dek).unwrap();
    let second = collection.wrap_version(OBJECT, &dek).unwrap();
    assert_ne!(&envelope[8..32], &second[8..32]);
    for wrong in [
        ObjectIdentity {
            object: ResourceId([99; 16]),
            ..OBJECT
        },
        ObjectIdentity {
            version: VersionId([99; 16]),
            ..OBJECT
        },
    ] {
        assert!(matches!(
            collection.unwrap_version(wrong, &envelope),
            Err(Error::Authentication)
        ));
    }
    let other_key = CollectionKey::generate(COLLECTION).unwrap();
    assert!(matches!(
        other_key.unwrap_version(OBJECT, &envelope),
        Err(Error::Authentication)
    ));
    let collection_envelope = recipient(RECIPIENT).wrap_collection(&collection).unwrap();
    assert!(matches!(
        collection.unwrap_version(OBJECT, &collection_envelope),
        Err(Error::InvalidEnvelope)
    ));
    for offset in [8, 32, ENVELOPE_BYTES - 1] {
        let mut corrupted = envelope;
        corrupted[offset] ^= 1;
        assert!(matches!(
            collection.unwrap_version(OBJECT, &corrupted),
            Err(Error::Authentication)
        ));
    }
    for length in 0..ENVELOPE_BYTES {
        assert!(matches!(
            collection.unwrap_version(OBJECT, &envelope[..length]),
            Err(Error::InvalidEnvelope)
        ));
    }
    let mut overlong = envelope.to_vec();
    overlong.push(0);
    assert!(matches!(
        collection.unwrap_version(OBJECT, &overlong),
        Err(Error::InvalidEnvelope)
    ));
}

#[test]
fn offline_recovery_secret_reopens_its_collection_after_reload() {
    let identity = RecipientIdentity {
        kind: RecipientKind::Recovery,
        ..RECIPIENT
    };
    let material = RecoverySecret::generate().unwrap();
    let recovery = material.recipient_key(identity).unwrap();
    let collection = CollectionKey::generate(COLLECTION).unwrap();
    let wrapped = recovery.wrap_collection(&collection).unwrap();
    let recovery_package_buffer = Zeroizing::new(*material.material_for_offline_package());
    drop(material);
    drop(recovery);
    drop(collection);

    let unrelated = RecoverySecret::generate()
        .unwrap()
        .recipient_key(identity)
        .unwrap();
    assert!(matches!(
        unrelated.unwrap_collection(COLLECTION, &wrapped),
        Err(Error::Authentication)
    ));
    let loaded = RecoverySecret::from_offline_package(recovery_package_buffer);
    assert!(
        loaded
            .recipient_key(identity)
            .unwrap()
            .unwrap_collection(COLLECTION, &wrapped)
            .is_ok()
    );
}
