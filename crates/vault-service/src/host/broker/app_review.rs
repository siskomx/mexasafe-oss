//! Intake of app review requests from the authenticated local account.

use std::collections::BTreeMap;

use vault_core::{policy::PrincipalId, storage::envelope::CollectionIdentity};
use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Mode, Refusal,
        app_review::{Entry, Reply, Request, State},
    },
};

use crate::{
    auth::ledger::{
        CollectionImportStatus, Error, FolderMigrationStatus, Ledger,
        app_reviews::{AppReview, Decision},
        windows_key,
    },
    coordinator::{Coordinator, SetupScope},
    documents::{migration::ConfiguredMigration, provision::ConfiguredImport},
    ipc::windows::service_user_sid,
    windows_security::pin_service_directory,
};

use super::{Configuration, catalog::VaultPaths};

pub(in crate::host) struct ReviewCollection {
    pub operator: PrincipalId,
    pub scope: SetupScope,
    first_import: bool,
    empty_root: Option<SetupScope>,
}

impl ReviewCollection {
    pub(in crate::host) fn published(&self, ledger: &Ledger) -> Result<bool, Error> {
        if self.first_import {
            match ledger.first_import_status(self.scope, self.operator)? {
                CollectionImportStatus::Committed(_) => Ok(true),
                CollectionImportStatus::NoSetupRecord => {
                    let Some(scope) = self.empty_root else {
                        return Ok(false);
                    };
                    ledger
                        .folder_migration_status(scope, self.operator)
                        .map(|status| matches!(status, FolderMigrationStatus::Published(_)))
                }
                CollectionImportStatus::RetryRequired => Ok(false),
            }
        } else {
            ledger
                .folder_migration_status(self.scope, self.operator)
                .map(|status| matches!(status, FolderMigrationStatus::Published(_)))
        }
    }
}

pub(in crate::host) fn review_collection(
    existing: &BTreeMap<[u8; 16], ConfiguredMigration>,
    dedicated: &BTreeMap<[u8; 16], ConfiguredImport>,
    collection: [u8; 16],
) -> Option<ReviewCollection> {
    if let Some(folder) = existing.get(&collection) {
        return Some(ReviewCollection {
            operator: folder.operator,
            scope: SetupScope {
                inventory: folder.resources.checkpoint_binding(folder.scope.inventory),
                ..folder.scope
            },
            first_import: false,
            empty_root: None,
        });
    }
    dedicated.get(&collection).map(|folder| ReviewCollection {
        operator: folder.operator,
        scope: folder.scope(),
        first_import: true,
        empty_root: folder.empty_root_scope().ok(),
    })
}

pub(super) fn handle(
    authority: &Coordinator,
    settings: &Configuration,
    id: RequestId,
    requester: PrincipalId,
    request: Request<'_>,
) -> Result<Reply, Refusal> {
    let vault = match request {
        Request::Submit { vault, .. } | Request::List { vault, .. } => vault,
    };
    if !settings.enrollments.contains_key(&(requester, vault)) {
        return Err(Refusal::Denied);
    }
    let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
    let paths = catalog.vaults.get(&vault).ok_or(Refusal::Denied)?;
    let service = service_user_sid().map_err(|_| Refusal::Unavailable)?;
    let _directory = pin_service_directory(&paths.ledger_directory, &service)
        .map_err(|_| Refusal::Unavailable)?;
    let ledger =
        windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
    match request {
        Request::Submit { candidate, .. } => {
            let folder = review_collection(
                &paths.folder_migrations,
                &paths.first_imports,
                candidate.collection,
            )
            .filter(|folder| folder.operator == requester)
            .ok_or(Refusal::Denied)?;
            if !authority
                .document_setup_assigned(requester, vault, candidate.collection)
                .map_err(|_| Refusal::Unavailable)?
                || !folder
                    .published(&ledger)
                    .map_err(|_| Refusal::Unavailable)?
            {
                return Err(Refusal::Denied);
            }
            ledger
                .queue_app_review(requester, id, folder.scope.collection.key_id, candidate)
                .map_err(|_| Refusal::Unavailable)?;
            Ok(Reply::Accepted)
        }
        Request::List { after, .. } => {
            let (reviews, more) = ledger
                .own_app_reviews(requester, after)
                .map_err(|_| Refusal::Unavailable)?;
            let entries = reviews
                .into_iter()
                .map(|review| {
                    let state =
                        app_review_status(authority, settings, &ledger, paths, vault, &review);
                    Entry {
                        ticket: review.ticket,
                        candidate: review.candidate,
                        state,
                    }
                })
                .collect();
            Ok(Reply::Page { entries, more })
        }
    }
}

fn app_review_status(
    authority: &Coordinator,
    settings: &Configuration,
    ledger: &Ledger,
    paths: &VaultPaths,
    vault: VaultId,
    review: &AppReview,
) -> State {
    let (profile, digest, revision) = match review.decision {
        Decision::Pending => return State::Pending,
        Decision::Declined => return State::Declined,
        Decision::Approved {
            profile,
            digest,
            revision,
        } => (profile, digest, revision),
    };
    let scope = CollectionIdentity {
        vault,
        collection: review.candidate.collection,
        key_id: review.generation,
    };
    let active_profile = settings.profile_review.get(&profile).is_some_and(|live| {
        live.issue.is_none() && live.digest == digest && live.revision == revision
    }) && settings
        .document_profiles
        .get(&profile)
        .is_some_and(|live| {
            live.allow_view
                && live.allow_edit == (review.candidate.mode == Mode::Edit)
                && !live.handoff_helper
                && live.resources.is_empty()
                && live.collections == [scope]
        });
    if !active_profile {
        return State::Approved;
    }
    let current = review_collection(
        &paths.folder_migrations,
        &paths.first_imports,
        scope.collection,
    )
    .is_some_and(|folder| {
        folder.scope.collection == scope
            && folder.operator == review.requester
            && matches!(
                authority.document_setup_assigned(review.requester, vault, scope.collection),
                Ok(true)
            )
            && matches!(folder.published(ledger), Ok(true))
    });
    if current {
        State::Published
    } else {
        State::Approved
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, fs, path::PathBuf, sync::Arc};

    use sha2::{Digest, Sha256};
    use vault_core::storage::{
        envelope::{RecipientIdentity, RecipientKind, recovery::PackageKey},
        manifest::Name,
        sqlite::Store,
    };
    use vault_protocol::{
        ProfileId, ResourceId,
        broker::app_review::{Candidate, Kind},
        document::app_policy::{Endpoint, Integration},
    };
    use zeroize::Zeroizing;

    use super::super::{DocumentAppReview, DocumentLaunch};
    use super::*;
    use crate::{
        auth::{ledger::LedgerKey, software_authenticator::SoftwareAuthenticator},
        documents::provision::{
            SetupAuthorization, initialize_empty_root, prepare_and_import_first,
        },
        sessions::ExecutionIdentity,
    };

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            for name in ["ledger.db", "store.db"] {
                for suffix in ["", "-wal", "-shm", "-journal"] {
                    let _ = fs::remove_file(self.0.join(format!("{name}{suffix}")));
                }
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    #[ignore = "requires a generated disposable host fixture policy"]
    fn folder_first_host_fixture_policy_decodes() {
        let path = std::env::var_os("MEXASAFE_FOLDER_FIRST_FIXTURE_POLICY").unwrap();
        let bytes = fs::read(path).unwrap();
        let policy = crate::installed_policy::decode(&bytes, 64).unwrap();
        let vault = &policy.vaults[&VaultId([4; 16])];
        assert_eq!(vault.first_imports.len(), 1);
        assert_eq!(vault.folder_migrations.len(), 2);
        assert_eq!(vault.collections.len(), 3);

        let text = std::str::from_utf8(&bytes).unwrap();
        let bootstrap = text
            .lines()
            .filter(|line| {
                !matches!(
                    line.split('\t').next().unwrap(),
                    "enrollment"
                        | "initial-enrollment"
                        | "recovery-recipient"
                        | "first-import"
                        | "folder-migration"
                        | "folder-resource"
                        | "grant"
                        | "document-profile"
                        | "document-profile-resource"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let bootstrap_policy = crate::installed_policy::decode(bootstrap.as_bytes(), 64).unwrap();
        assert!(bootstrap_policy.enrollments.is_empty());
        let mount_policy = bootstrap.replace("\\Workspace\n", "\\Mounts\n");
        assert!(crate::installed_policy::decode(mount_policy.as_bytes(), 64).is_some());
    }

    #[test]
    fn app_review_publication_requires_the_verified_folder_and_live_grant() {
        check_app_review_publication(false);
    }

    #[test]
    fn installer_review_can_publish_for_a_verified_empty_dedicated_root() {
        check_app_review_publication(true);
    }

    fn check_app_review_publication(empty_root: bool) {
        let vault = VaultId([1; 16]);
        let collection = CollectionIdentity {
            vault,
            collection: [2; 16],
            key_id: [3; 16],
        };
        let requester = PrincipalId([4; 16]);
        let recipient = RecipientIdentity {
            vault,
            principal: requester,
            record_id: [5; 16],
            key_id: [6; 16],
            kind: RecipientKind::Credential,
        };
        let recovery = RecipientIdentity {
            record_id: [7; 16],
            key_id: [8; 16],
            kind: RecipientKind::Recovery,
            ..recipient
        };
        let content = b"disposable first import";
        let import = ConfiguredImport {
            operator: requester,
            collection,
            credential: recipient.record_id,
            recovery,
            resource: ResourceId([9; 16]),
            name: Name::new("notes").unwrap(),
            length: content.len() as u64,
            sha256: Sha256::digest(content).into(),
        };

        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-app-review-{:032x}",
            u128::from_be_bytes(id)
        ));
        fs::create_dir(&root).unwrap();
        let scratch = Scratch(root);
        let mut ledger = Ledger::create(
            &scratch.0.join("ledger.db"),
            LedgerKey::from_protected_storage(vault, Zeroizing::new([10; 32])),
        )
        .unwrap();
        let mut store = Store::create(&scratch.0.join("store.db"), collection).unwrap();
        let authority = Coordinator::with_setup_grants(
            [11; 8],
            10,
            Vec::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([(requester, vault, collection.collection)]),
        );
        let new_authenticator = |ledger: &Ledger| {
            SoftwareAuthenticator::from_folder_first_seed(
                recipient,
                "app-review-fixture.test",
                &ledger.folder_first_fixture_seed(),
            )
        };
        let mut authenticator = new_authenticator(&ledger);
        ledger.insert(authenticator.enrollment([12; 32])).unwrap();

        let profile = ProfileId([13; 16]);
        let ticket = RequestId([14; 16]);
        let digest = [15; 32];
        let revision = [16; 32];
        let (kind, mode, name) = if empty_root {
            (Kind::Installer, Mode::Edit, "Disposable.msi")
        } else {
            (Kind::Executable, Mode::View, "Disposable.exe")
        };
        let candidate = Candidate {
            collection: collection.collection,
            digest: if empty_root { [22; 32] } else { digest },
            kind,
            mode,
            name,
        };
        let mut settings = Configuration {
            normal_desktop_folders: Default::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_programs: Default::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_mount_paths: Default::default(),
            grants: Vec::new(),
            managed_document_grants: Vec::new(),
            managed_directory_reviews: BTreeMap::new(),
            managed_audit_bindings: BTreeMap::new(),
            accounts: BTreeMap::new(),
            enrollments: BTreeMap::new(),
            intake_profile: profile,
            reference_editor: None,
            document_profiles: BTreeMap::new(),
            profile_review: BTreeMap::new(),
            shared_hosts: BTreeMap::new(),
            shared_views: None,
            host_provider: None,
            workspace_parent: PathBuf::new(),
            approve: Arc::new(|_, _, _| unreachable!()),
            renewal: None,
            database: None,
            export: None,
            folder: None,
            file_import: None,
            history_provider: None,
            catalog: None,
        };
        let paths = VaultPaths {
            device_association: Default::default(),
            ledger_directory: scratch.0.clone(),
            collections: BTreeMap::new(),
            replicas: BTreeMap::new(),
            history_grants: BTreeMap::new(),
            databases: BTreeMap::new(),
            postgres: BTreeMap::new(),
            sql_server: BTreeMap::new(),
            database_setups: BTreeMap::new(),
            postgres_setups: BTreeMap::new(),
            sql_server_setups: BTreeMap::new(),
            registration: None,
            recovery_recipients: BTreeMap::new(),
            first_imports: BTreeMap::from([(collection.collection, import)]),
            folder_migrations: BTreeMap::new(),
            local_shares: BTreeMap::new(),
        };
        ledger
            .queue_app_review(requester, ticket, collection.key_id, candidate)
            .unwrap();
        let review = ledger.app_review_for_maintenance(ticket).unwrap().unwrap();
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Pending
        );
        ledger
            .decide_app_review(
                &review,
                Decision::Approved {
                    profile,
                    digest,
                    revision,
                },
            )
            .unwrap();
        let review = ledger.app_review_for_maintenance(ticket).unwrap().unwrap();
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Approved
        );

        settings.profile_review.insert(
            profile,
            DocumentAppReview {
                digest,
                revision,
                label: "Disposable".into(),
                editable: mode == Mode::Edit,
                issue: None,
                integration: Integration {
                    endpoint: Endpoint::NamedWorkspace,
                    transfer_limit: 1024,
                },
                resources: BTreeSet::new(),
                collections: vec![collection],
            },
        );
        settings.document_profiles.insert(
            profile,
            DocumentLaunch {
                file_types: Default::default(),
                executable: PathBuf::new(),
                label: "Disposable".into(),
                allow_view: true,
                allow_edit: mode == Mode::Edit,
                handoff_helper: false,
                read_handle: false,
                named_workspace: true,
                workspace_provider: None,
                workspace_working_directory: false,
                workspace_app_helpers: BTreeMap::new(),
                workspace_name: None,
                workspace_temp: false,
                transfer_limit: 1024,
                launch_policy: Default::default(),
                resources: BTreeSet::new(),
                collections: vec![collection],
            },
        );
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Approved
        );

        let current = ledger.current(recipient.record_id).unwrap();
        let configured = &paths.first_imports[&collection.collection];
        let execution = ExecutionIdentity {
            principal: requester,
            logon: 1,
            windows_session: 1,
            process_instance: [23; 16],
            profile,
        };
        let attempt = empty_root.then(|| {
            authority
                .begin_setup(
                    authority.now() + 60_000,
                    execution,
                    configured.empty_root_scope().unwrap(),
                )
                .unwrap()
                .0
        });
        let challenge = attempt
            .as_ref()
            .map_or([17; 32], |attempt| attempt.challenge());
        let request = current.request(challenge).unwrap();
        let proof = authenticator
            .verify_fixture_approval(&authority, &current, challenge, &request)
            .unwrap();
        let proof = ledger.accept(challenge, proof).unwrap();
        let key = PackageKey::generate().unwrap();
        let package = key
            .unlock(recovery, &key.create(recovery).unwrap())
            .unwrap();
        if let Some(attempt) = attempt {
            initialize_empty_root(
                &mut ledger,
                &mut store,
                proof,
                &package,
                configured,
                SetupAuthorization {
                    authority: &authority,
                    attempt,
                    execution,
                },
                (&|_| Ok(u64::MAX), 0),
            )
            .unwrap();
            authority.cancel_setup(attempt).unwrap();
            assert!(matches!(
                ledger.resource(configured.resource, recipient.record_id),
                Err(Error::MissingResource)
            ));
        } else {
            prepare_and_import_first(
                &mut ledger,
                &mut store,
                proof,
                &package,
                configured.document(),
                content.as_slice(),
            )
            .unwrap();
        }
        drop(ledger);
        let mut ledger = Ledger::open(
            &scratch.0.join("ledger.db"),
            LedgerKey::from_protected_storage(vault, Zeroizing::new([10; 32])),
        )
        .unwrap();
        let current = ledger.current(recipient.record_id).unwrap();
        assert_eq!(current.counter, 1);
        let mut restarted = new_authenticator(&ledger);
        assert!(restarted.restore_fixture_counter(&current, [12; 32]));
        let restart_authority = Coordinator::new([19; 8], 10, Vec::new());
        let challenge = [20; 32];
        let request = current.request(challenge).unwrap();
        let proof = restarted
            .verify_fixture_approval(&restart_authority, &current, challenge, &request)
            .unwrap();
        ledger.accept(challenge, proof).unwrap();
        assert_eq!(ledger.current(recipient.record_id).unwrap().counter, 2);
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Published
        );

        settings
            .document_profiles
            .get_mut(&profile)
            .unwrap()
            .allow_edit = mode != Mode::Edit;
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Approved
        );
        let grant = settings.document_profiles.get_mut(&profile).unwrap();
        grant.allow_edit = mode == Mode::Edit;
        grant.collections[0].key_id = [18; 16];
        assert_eq!(
            app_review_status(&authority, &settings, &ledger, &paths, vault, &review),
            State::Approved
        );
    }
}
