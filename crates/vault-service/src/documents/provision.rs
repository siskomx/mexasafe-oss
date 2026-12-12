//! Initialize a collection with its first verified document and catalog row.

use std::io::Read;

use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{
            self, CollectionIdentity, CollectionKey, ENVELOPE_BYTES, RecipientIdentity,
            RecipientKey, recovery::UnlockedPackage,
        },
        manifest::{Entry, ManifestId, Name, Target},
        object::VersionId,
        sqlite::{self, Store},
    },
};
use vault_protocol::{ResourceId, prompt};

use crate::{
    auth::ledger::{
        self, CollectionRecoveryRecord, CollectionSetup, DurableAssertion, ImportCompletion,
        Ledger,
        catalog::{Resource, SetupRoute},
    },
    coordinator::{self, Coordinator, PublishError, SetupAttempt, SetupScope},
    sessions::ExecutionIdentity,
};

use super::{SavedVersion, fresh_id, object_digest};

mod dedicated_root;
pub use dedicated_root::initialize_empty_root;

#[derive(Clone, Copy)]
pub struct InitialDocument<'a> {
    pub collection: CollectionIdentity,
    pub resource: ResourceId,
    pub name: &'a str,
    pub length: u64,
    /// Expected plaintext digest from the trusted source inventory.
    pub sha256: [u8; 32],
    /// Keep the same authenticated envelopes when resuming this import.
    pub credential_envelope: &'a [u8; ENVELOPE_BYTES],
    pub recovery_envelope: &'a [u8; ENVELOPE_BYTES],
}

pub struct FirstDocument<'a> {
    pub collection: CollectionIdentity,
    pub resource: ResourceId,
    pub name: &'a str,
    pub length: u64,
    pub sha256: [u8; 32],
}

/// The deployment-selected inventory and enrollment for a collection's first import.
pub struct ConfiguredImport {
    pub operator: PrincipalId,
    pub collection: CollectionIdentity,
    pub credential: [u8; 16],
    pub recovery: RecipientIdentity,
    pub resource: ResourceId,
    pub name: Name,
    pub length: u64,
    pub sha256: [u8; 32],
}

impl ConfiguredImport {
    pub fn document(&self) -> FirstDocument<'_> {
        FirstDocument {
            collection: self.collection,
            resource: self.resource,
            name: self.name.as_str(),
            length: self.length,
            sha256: self.sha256,
        }
    }

    pub fn scope(&self) -> SetupScope {
        SetupScope {
            collection: self.collection,
            credential: self.credential,
            recovery: self.recovery,
            inventory: self.document().inventory(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct SetupAuthorization<'a> {
    pub authority: &'a Coordinator,
    pub attempt: SetupAttempt,
    pub execution: ExecutionIdentity,
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Ledger(ledger::Error),
    Envelope(envelope::Error),
    Storage(sqlite::Error),
    Entropy(getrandom::Error),
    InvalidName,
    InvalidBinding,
    ExistingCollection,
    CatalogConflict,
    ContentMismatch,
}

/// Call from service management after fresh setup authorization and durable
/// credential verification. The two envelopes must already be recoverable
/// by the authorized setup workflow. Use a service-owned store and source.
///
/// A retry takes the same IDs, name, length, digest, and envelopes. If the
/// first root already exists, validate it and finish publishing the catalog
/// without rereading or replacing the source. No source path is modified.
pub fn import_first(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    recovery: &UnlockedPackage,
    document: InitialDocument<'_>,
    source: impl Read,
) -> Result<SavedVersion, Error> {
    let credential = credential.into_recipient_key().map_err(Error::Envelope)?;
    import_with_recipient(
        ledger,
        store,
        &credential,
        recovery,
        document,
        source,
        (None, SetupRoute::Document),
    )
}

/// Run after setup authorization and after verifying the separately held
/// recovery package. The store must come from trusted deployment policy.
/// Fresh hardware verification is required for each retry.
pub fn prepare_and_import_first(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    document: FirstDocument<'_>,
    source: impl Read,
) -> Result<SavedVersion, Error> {
    prepare_first(
        ledger,
        store,
        credential,
        package,
        document,
        source,
        (None, SetupRoute::Document),
    )
}

/// Import through the exact pending setup attempt. The caller resolves the
/// source, store, and recovery identity from the approved setup workflow.
pub fn import_authorized(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    document: FirstDocument<'_>,
    source: impl Read,
    authorization: SetupAuthorization<'_>,
) -> Result<SavedVersion, Error> {
    initialize_authorized(
        ledger,
        store,
        credential,
        package,
        document,
        source,
        (authorization, SetupRoute::Document),
    )
}

pub(crate) fn initialize_authorized(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    document: FirstDocument<'_>,
    source: impl Read,
    (authorization, route): (SetupAuthorization<'_>, SetupRoute),
) -> Result<SavedVersion, Error> {
    let SetupAuthorization {
        authority,
        attempt,
        execution,
    } = authorization;
    authority
        .require_setup(attempt, execution)
        .map_err(Error::Authority)?;
    let recipient = credential.recipient();
    let expected = SetupScope {
        collection: document.collection,
        credential: recipient.record_id,
        recovery: package.recipient_key().identity(),
        inventory: document.inventory_for(route),
    };
    let result = if attempt.is_database() == (route == SetupRoute::Database)
        && attempt.scope() == expected
        && credential.challenge() == attempt.challenge()
        && recipient.principal == execution.principal
    {
        prepare_first(
            ledger,
            store,
            credential,
            package,
            document,
            source,
            (Some(authorization), route),
        )
    } else {
        Err(Error::InvalidBinding)
    };
    if result.is_err() {
        authority.cancel_setup(attempt).map_err(Error::Authority)?;
    }
    result
}

fn prepare_first(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    document: FirstDocument<'_>,
    source: impl Read,
    (authorization, route): (Option<SetupAuthorization<'_>>, SetupRoute),
) -> Result<SavedVersion, Error> {
    let credential = credential.into_recipient_key().map_err(Error::Envelope)?;
    let recipient = credential.identity();
    let recovery = package.recipient_key();
    let collection = document.collection;
    if recipient.vault != collection.vault
        || recovery.identity().vault != recipient.vault
        || collection.collection == [0; 16]
        || collection.key_id == [0; 16]
        || document.resource.0 == [0; 16]
    {
        return Err(Error::InvalidBinding);
    }
    parse_name(document.name)?;
    prompt::validate_label(document.name).map_err(|_| Error::InvalidName)?;
    let inventory = document.inventory_for(route);
    let setup = match ledger.collection_setup(collection).map_err(Error::Ledger)? {
        Some(setup) => setup,
        None => {
            if route == SetupRoute::Database {
                ledger
                    .require_unused_resource(document.resource)
                    .map_err(Error::Ledger)?;
            }
            let key = CollectionKey::generate(collection).map_err(Error::Envelope)?;
            if store.head(&key).map_err(Error::Storage)?.is_some() {
                return Err(Error::ExistingCollection);
            }
            let setup = CollectionSetup {
                credential: recipient,
                credential_envelope: credential.wrap_collection(&key).map_err(Error::Envelope)?,
                recovery: CollectionRecoveryRecord {
                    recipient: recovery.identity(),
                    envelope: recovery.wrap_collection(&key).map_err(Error::Envelope)?,
                },
                inventory,
            };
            ledger
                .initialize_collection_setup(collection, &setup)
                .map_err(Error::Ledger)?;
            setup
        }
    };
    if setup.credential != recipient
        || setup.recovery.recipient != recovery.identity()
        || setup.inventory != inventory
    {
        return Err(Error::Ledger(ledger::Error::CollectionSetupConflict));
    }
    import_with_recipient(
        ledger,
        store,
        &credential,
        package,
        InitialDocument {
            collection,
            resource: document.resource,
            name: document.name,
            length: document.length,
            sha256: document.sha256,
            credential_envelope: &setup.credential_envelope,
            recovery_envelope: &setup.recovery.envelope,
        },
        source,
        (authorization, route),
    )
}

fn import_with_recipient(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: &RecipientKey,
    recovery: &UnlockedPackage,
    document: InitialDocument<'_>,
    source: impl Read,
    (authorization, route): (Option<SetupAuthorization<'_>>, SetupRoute),
) -> Result<SavedVersion, Error> {
    let recipient = credential.identity();
    let recovery = recovery.recipient_key();
    if recipient.vault != document.collection.vault
        || recovery.identity().vault != recipient.vault
        || document.resource.0 == [0; 16]
    {
        return Err(Error::InvalidBinding);
    }
    let current = ledger.current(recipient.record_id).map_err(Error::Ledger)?;
    if current.credential.recipient() != recipient {
        return Err(Error::InvalidBinding);
    }

    prompt::validate_label(document.name).map_err(|_| Error::InvalidName)?;
    let catalog = Resource {
        name: parse_name(document.name)?,
        directories: Vec::new(),
        collection: document.collection,
        envelope: *document.credential_envelope,
    };
    let registered = match route {
        SetupRoute::Document => ledger.resource(document.resource, recipient.record_id),
        SetupRoute::Database => ledger.database_resource(
            document.resource,
            recipient.record_id,
            recipient.principal,
            document.collection,
        ),
    };
    let catalog_exists = match registered {
        Ok(existing) if existing == catalog => true,
        Ok(_) => return Err(Error::CatalogConflict),
        Err(ledger::Error::MissingResource) => false,
        Err(error) => return Err(Error::Ledger(error)),
    };
    if !catalog_exists && route == SetupRoute::Database {
        ledger
            .require_unused_resource(document.resource)
            .map_err(Error::Ledger)?;
    }
    let key = credential
        .unwrap_collection(document.collection, document.credential_envelope)
        .map_err(Error::Envelope)?;
    let recovery_key = recovery
        .unwrap_collection(document.collection, document.recovery_envelope)
        .map_err(Error::Envelope)?;
    let recovery_record = CollectionRecoveryRecord {
        recipient: recovery.identity(),
        envelope: *document.recovery_envelope,
    };
    let inventory = FirstDocument {
        collection: document.collection,
        resource: document.resource,
        name: document.name,
        length: document.length,
        sha256: document.sha256,
    }
    .inventory_for(route);
    let expected_setup = CollectionSetup {
        credential: recipient,
        credential_envelope: *document.credential_envelope,
        recovery: recovery_record,
        inventory,
    };
    let recorded_setup = ledger
        .collection_setup(document.collection)
        .map_err(Error::Ledger)?;
    if recorded_setup
        .as_ref()
        .is_some_and(|setup| *setup != expected_setup)
    {
        return Err(Error::Ledger(ledger::Error::CollectionSetupConflict));
    }
    if ledger
        .collection_recovery(document.collection)
        .map_err(Error::Ledger)?
        .is_some_and(|existing| existing != recovery_record)
    {
        return Err(Error::Ledger(ledger::Error::RecoveryBindingConflict));
    }

    let existing = match store.head(&key).map_err(Error::Storage)? {
        Some(head) if head.sequence > 1 && catalog_exists && recorded_setup.is_some() => {
            Some(store.head_at(&key, 1).map_err(Error::Storage)?)
        }
        current => current,
    };
    let root = match existing {
        Some(head) if head.sequence == 1 => head.root,
        Some(_) => return Err(Error::ExistingCollection),
        None if catalog_exists => return Err(Error::CatalogConflict),
        None => {
            let root = ManifestId {
                directory: fresh_id().map_err(Error::Entropy)?,
                revision: fresh_id().map_err(Error::Entropy)?,
            };
            let version = VersionId(fresh_id().map_err(Error::Entropy)?);
            let target = store
                .stage_object(&key, document.resource, version, document.length, source)
                .map_err(Error::Storage)?;
            let entry = Entry {
                name: parse_name(document.name)?,
                target,
            };
            store
                .stage_directory(&key, root, &[entry])
                .map_err(Error::Storage)?;
            root
        }
    };
    let version = verify_document(store, &key, &recovery_key, root, &document)?;
    ledger
        .initialize_collection_recovery(document.collection, recovery_record, Some(&expected_setup))
        .map_err(Error::Ledger)?;
    let head = match existing {
        Some(head) => head,
        None => {
            let prepared = store.prepare(&key, None, root).map_err(Error::Storage)?;
            match authorization {
                Some(SetupAuthorization {
                    authority,
                    attempt,
                    execution,
                }) => authority
                    .commit_setup_step(attempt, execution, || store.publish(prepared))
                    .map_err(|error| match error {
                        PublishError::Authority(error) => Error::Authority(error),
                        PublishError::Storage(error) => Error::Storage(error),
                    })?,
                None => store.publish(prepared).map_err(Error::Storage)?,
            }
        }
    };
    ledger
        .initialize_resource(
            document.resource,
            recipient,
            catalog,
            ImportCompletion {
                route,
                setup: &expected_setup,
                version,
            },
            |tx| match authorization {
                Some(SetupAuthorization {
                    authority,
                    attempt,
                    execution,
                }) => authority
                    .commit_setup(attempt, execution, || tx.commit())
                    .map_err(|error| match error {
                        PublishError::Authority(error) => ledger::Error::Authority(error),
                        PublishError::Storage(error) => ledger::Error::DurabilityUnknown(error),
                    }),
                None => tx.commit().map_err(ledger::Error::DurabilityUnknown),
            },
        )
        .map_err(|error| match error {
            ledger::Error::Authority(error) => Error::Authority(error),
            error => Error::Ledger(error),
        })?;
    Ok(SavedVersion { head, version })
}

impl FirstDocument<'_> {
    pub fn inventory(&self) -> [u8; 32] {
        self.inventory_for(SetupRoute::Document)
    }

    pub(crate) fn inventory_for(&self, route: SetupRoute) -> [u8; 32] {
        let mut digest = Sha256::new();
        match route {
            SetupRoute::Document => digest.update(b"Mexasafe first document inventory v1"),
            SetupRoute::Database => digest.update(b"Mexasafe initial SQLite inventory v1"),
        }
        digest.update(self.resource.0);
        digest.update(self.length.to_le_bytes());
        digest.update(self.sha256);
        digest.update(self.name.as_bytes());
        digest.finalize().into()
    }
}

fn verify_document(
    store: &Store,
    key: &CollectionKey,
    recovery: &CollectionKey,
    root: ManifestId,
    expected: &InitialDocument<'_>,
) -> Result<VersionId, Error> {
    let entries = store.read_directory(key, root).map_err(Error::Storage)?;
    let [entry] = entries.as_slice() else {
        return Err(Error::ExistingCollection);
    };
    let Target::File {
        object,
        version,
        length,
        ..
    } = entry.target
    else {
        return Err(Error::ExistingCollection);
    };
    if entry.name.as_str() != expected.name
        || object != expected.resource
        || length != expected.length
    {
        return Err(Error::ContentMismatch);
    }
    store
        .read_directory(recovery, root)
        .map_err(Error::Storage)?;
    if object_digest(
        |output| store.read_object(key, &entry.target, output),
        || Ok(()),
    )
    .map_err(Error::Storage)?
        != expected.sha256
    {
        return Err(Error::ContentMismatch);
    }
    Ok(version)
}

fn parse_name(name: &str) -> Result<Name, Error> {
    Name::new(name).map_err(|_| Error::InvalidName)
}
