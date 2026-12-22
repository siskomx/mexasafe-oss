//! ADR 0776: seed disposable Office files for the installed-service software-key test.

use std::{
    collections::BTreeMap,
    fs, io,
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::{CollectionKey, RecipientIdentity, RecipientKind},
    manifest::{Entry, ManifestId, Name, Target},
};
use vault_protocol::{
    VersionId,
    windows::companion::{
        DesktopAccess, DesktopLabels, DesktopRequest, LeaseConnection, OpenRequest,
    },
};

use crate::{
    auth::{ledger::catalog::Resource, software_authenticator::SoftwareAuthenticator},
    ipc::windows::{NativeLogon, token_user_sid},
};

use super::{
    CollectionIdentity, Configuration, PrincipalId, ResourceId, Store, VaultId, assemble,
    collection_policy, startup_policy, untrusted, windows_key,
};

const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VaultId([4; 16]),
    collection: [5; 16],
    key_id: [9; 16],
};
const PRINCIPAL: PrincipalId = PrincipalId([3; 16]);
const CREDENTIAL: [u8; 16] = [6; 16];
const FIXTURE_FILES: [(u8, &str); 2] = [(7, "Sample report.docx"), (8, "Sample workbook.xlsx")];
const MEDIA_FIXTURE_MARKER: &str = "enable-installed-media-software-key";
const SETUP_LAYOUT_MARKER: &str = "enable-setup-layout-fixture";
const MILESTONE_3_KEY_MARKER: &str = "enable-milestone-3-software-key";
const REMOVE_KEY_REQUEST: &str = "office-fixture-remove-key";
const KEY_REMOVED: &str = "office-fixture-key-removed";
const MEDIA_FIXTURE_FILE: (u8, &str) = (7, "Protected sample.wav");
const NOTE_FIXTURE_MARKER: &str = "enable-installed-note-fixture";
const NOTE_FIXTURE_FILE: (u8, &str) = (7, "Protected note.txt");
const NOTE_FIXTURE_BYTES: &[u8] =
    "Mexasafe protected note\nSynthetic qualification data: café.\n".as_bytes();
const NOTE_FIXTURE_SHA256: &str =
    "06073B27D135821B47E9C2F970BE35604027A48FE0AB6166D860FDD0C30BE9B6";
const PDF_FIXTURE_MARKER: &str = "enable-installed-pdf-fixture";
const PDF_FIXTURE_FILE: (u8, &str) = (7, "Protected sample.pdf");
const PDF_FIXTURE_SHA256: &str = "64BFA16F493E145BBF7B0E79676C9F99DF3F5E96715E3B96BC9764063126532D";
const MEDIA_FIXTURE_SHA256: &str =
    "71D93EF76E5FF6087D522277E83309F1D8D790E9B756324DEC73D216EA57CC75";
const MEDIA_FIXTURE_SAVED_SHA256: &str =
    "76436E1DDC83358C0086D6C0E2F3616A4927E36F083387E92C334D16E054CB7E";
static SAVE_AUDIT: OnceLock<(PathBuf, CollectionKey)> = OnceLock::new();
static MEDIA_AUDIT: OnceLock<(PathBuf, CollectionKey)> = OnceLock::new();
static PRESENCE_CONTROL: OnceLock<(PathBuf, Arc<Mutex<SoftwareAuthenticator>>)> = OnceLock::new();
static FOLDER_FIRST_NEXT_SAMPLE: OnceLock<AtomicU64> = OnceLock::new();

pub(in crate::host) fn load_office_fixture() -> io::Result<Configuration> {
    let (stage, root) = disposable_stage()?;
    record_launch_privileges(&root);
    let configuration = prepare(&stage, &root)?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    crate::host::audit_events::enable_fixture_activity();
    Ok(configuration)
}

// ADR 0776: SCM's generic failure status does not retain the broker's error message.
pub(in crate::host) fn report_office_fixture_failure(error: &io::Error) {
    if let Ok((_, root)) = disposable_stage() {
        let _ = fs::write(root.join("office-fixture-startup.txt"), error.to_string());
    }
}

pub(in crate::host) fn folder_first_fixture_root() -> Option<PathBuf> {
    let (stage, root) = disposable_stage().ok()?;
    stage
        .join("enable-folder-first-import-fixture")
        .is_file()
        .then_some(root)
}

pub(in crate::host) fn milestone_3_authenticator() -> Option<&'static Mutex<SoftwareAuthenticator>>
{
    let (root, authenticator) = PRESENCE_CONTROL.get()?;
    root.join(MILESTONE_3_KEY_MARKER)
        .is_file()
        .then_some(authenticator.as_ref())
}

pub(in crate::host) fn milestone_3_capture_hold(
    resource: vault_protocol::ResourceId,
) -> Option<PathBuf> {
    let (root, _) = PRESENCE_CONTROL.get()?;
    milestone_3_authenticator()?;
    let marker = root.join(format!(
        "ms3-hold-initial-capture-{:032x}",
        u128::from_be_bytes(resource.0)
    ));
    marker.is_file().then_some(marker)
}

pub(in crate::host) fn milestone_3_attestation() -> io::Result<(Vec<u8>, p256::ecdsa::SigningKey)> {
    let (root, _) = PRESENCE_CONTROL.get().ok_or_else(untrusted)?;
    let leaf = fs::read(root.join("ms3-attestation-leaf.der"))?;
    let bytes = zeroize::Zeroizing::new(fs::read(root.join("ms3-attestation-leaf.key"))?);
    let signing = p256::ecdsa::SigningKey::from_slice(&bytes).map_err(fixture_error)?;
    Ok((leaf, signing))
}

pub(in crate::host) fn exchange_fixture_host_assertion(
    authority: &crate::coordinator::Coordinator,
    enrollment: &crate::auth::ledger::CurrentEnrollment,
    binding: vault_protocol::prompt::Binding,
    host: crate::sharing::RecipientChallenge,
    deadline: Instant,
    current: impl Fn() -> bool,
) -> Option<crate::sharing::Connection> {
    use crate::auth::prompt::{encode_capture, verify_shared_capture};

    let challenge = host.challenge();
    let request = enrollment.request(binding.challenge).ok()?;
    if !current()
        || Instant::now() >= deadline
        || challenge.challenge != binding.challenge
        || challenge.rp_id != request.rp_id()
        || challenge.credential != request.credential_id()
    {
        return None;
    }
    let assertion = {
        let mut fixture = milestone_3_authenticator()?.lock().ok()?;
        if !fixture.has_recipient(enrollment.credential.recipient()) {
            return None;
        }
        fixture.capture_fixture_assertion(authority, &request)?
    };
    let mut frame = zeroize::Zeroizing::new(vec![0; vault_protocol::prompt::MAX_REPLY_BYTES]);
    let used = encode_capture(binding, &assertion, &mut frame).ok()?;
    let signed = verify_shared_capture(enrollment, binding, &frame[..used]).ok()??;
    if !current() || Instant::now() >= deadline {
        return None;
    }
    let connection = host
        .submit_before(signed.assertion(), deadline)
        .ok()?
        .confirm_before(deadline)
        .ok()?;
    (current() && Instant::now() < deadline).then_some(connection)
}

pub(in crate::host) fn desktop_trace_fixture_root() -> Option<PathBuf> {
    let (stage, root) = disposable_stage().ok()?;
    (stage.join("enable-folder-first-import-fixture").is_file()
        || root.join("enable-desktop-window-trace").is_file())
    .then_some(root)
}

pub(in crate::host) fn permits_media_fixture_approval(
    vault: VaultId,
    resource: ResourceId,
    profile: vault_protocol::ProfileId,
) -> bool {
    vault == COLLECTION.vault
        && resource == ResourceId([MEDIA_FIXTURE_FILE.0; 16])
        && profile == vault_protocol::ProfileId([0x31; 16])
        && disposable_stage().is_ok_and(|(stage, _)| stage.join(MEDIA_FIXTURE_MARKER).is_file())
}

pub(in crate::host) fn media_renewal_fixture_enabled(
    vault: VaultId,
    resource: ResourceId,
    profile: vault_protocol::ProfileId,
) -> bool {
    permits_media_fixture_approval(vault, resource, profile)
        && disposable_stage().is_ok_and(|(stage, _)| {
            stage
                .join("enable-installed-media-renewal-fixture")
                .is_file()
        })
}

// The disposable setup-layout VM has only the software key, so it also answers
// file-details and restore approvals there.
pub(in crate::host) fn setup_layout_fixture_enabled() -> bool {
    disposable_stage().is_ok_and(|(stage, _)| stage.join(SETUP_LAYOUT_MARKER).is_file())
}

pub(in crate::host) fn media_save_fixture_enabled() -> bool {
    disposable_stage().is_ok_and(|(stage, _)| {
        stage.join(MEDIA_FIXTURE_MARKER).is_file()
            && stage.join("enable-installed-media-save-fixture").is_file()
    })
}

// Only a deliberately marked test installation can simulate a new device.
pub(in crate::host) fn replacement_fixture() -> Option<&'static Mutex<SoftwareAuthenticator>> {
    let (stage, root) = disposable_stage().ok()?;
    let (active, key) = PRESENCE_CONTROL.get()?;
    (active == &root
        && stage.join(SETUP_LAYOUT_MARKER).is_file()
        && stage.join("enable-folder-first-import-fixture").is_file()
        && stage.join("enable-replacement-key-fixture").is_file()
        && !root.join(MILESTONE_3_KEY_MARKER).is_file())
    .then_some(key.as_ref())
}

fn disposable_stage() -> io::Result<(PathBuf, PathBuf)> {
    let executable = std::env::current_exe()?;
    let stage = executable.parent().ok_or_else(untrusted)?;
    let stage_name = stage
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(untrusted)?;
    if !stage.join("enable-installed-office-software-key").is_file() {
        return Err(untrusted());
    }
    let is_fixture_id =
        |value: &str| value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    let program_data = PathBuf::from(std::env::var_os("ProgramData").ok_or_else(untrusted)?);
    let root = if stage_name == "Mexasafe" && stage.join(SETUP_LAYOUT_MARKER).is_file() {
        // ADR 0801: exercise the layout `mexasafe-setup setup` writes.
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or_else(untrusted)?);
        if stage.parent() != Some(program_files.as_path())
            || !stage.join("enable-folder-first-import-fixture").is_file()
        {
            return Err(untrusted());
        }
        program_data.join("Mexasafe")
    } else if stage_name == "Mexasafe"
        && (stage.join("enable-folder-first-import-fixture").is_file()
            || stage.join(MEDIA_FIXTURE_MARKER).is_file())
    {
        // The administrator GUI expects the canonical package directory. Only
        // the disposable test binary accepts a run marker in that directory.
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or_else(untrusted)?);
        if stage.parent() != Some(program_files.as_path()) {
            return Err(untrusted());
        }
        let marker = fs::read_to_string(stage.join("folder-first-fixture-id"))?;
        let marker = marker.trim_end_matches(['\r', '\n']);
        if !is_fixture_id(marker) {
            return Err(untrusted());
        }
        program_data.join("MexasafeFolderFirstLab").join(marker)
    } else {
        if !stage_name
            .strip_prefix("MexasafeOfficeFixture-")
            .is_some_and(is_fixture_id)
        {
            return Err(untrusted());
        }
        program_data.join("MexasafeOfficeLab").join(stage_name)
    };
    Ok((stage.to_owned(), root))
}

// ADR 0776: distinguish absent privileges from disabled privileges in the SCM token.
fn record_launch_privileges(root: &Path) {
    let Some(windows) = std::env::var_os("SystemRoot") else {
        return;
    };
    let image = PathBuf::from(windows).join("System32").join("whoami.exe");
    let Ok(output) = std::process::Command::new(image)
        .args(["/priv", "/fo", "csv", "/nh"])
        .output()
    else {
        return;
    };
    if output.status.success() {
        let text = String::from_utf8_lossy(&output.stdout);
        let fields = text
            .lines()
            .filter(|line| {
                line.starts_with("\"SeIncreaseQuotaPrivilege\"")
                    || line.starts_with("\"SeAssignPrimaryTokenPrivilege\"")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let _ = fs::write(root.join("office-fixture-launch-privileges.txt"), fields);
    }
}

fn prepare(stage: &Path, root: &Path) -> io::Result<Configuration> {
    let mut policy =
        startup_policy().map_err(|error| io::Error::other(format!("policy: {error}")))?;
    if root.join(MILESTONE_3_KEY_MARKER).is_file() && !policy.shared_client_enrollments.is_empty() {
        return prepare_shared_recipient(policy, root);
    }
    if root.join("enable-collection-save-review-fixture").is_file() {
        let profile = policy
            .document_profiles
            .get_mut(&super::ProfileId([0x3b; 16]))
            .ok_or_else(untrusted)?;
        if !profile.enable_mounted_writer_fixture(&stage.join("bulk-writer-fixture.exe")) {
            return Err(io::Error::other("invalid mounted writer fixture profile"));
        }
        profile.collections.push(CollectionIdentity {
            vault: COLLECTION.vault,
            collection: [0x21; 16],
            key_id: [0x23; 16],
        });
    }
    // The setup layout carries random IDs from `mexasafe-setup setup`; the
    // other fixtures use fixed ones.
    let setup_layout = stage.join(SETUP_LAYOUT_MARKER).is_file();
    if policy.vaults.len() != 1 {
        return Err(io::Error::other("unexpected disposable enrollment policy"));
    }
    let (principal, vault, credential) =
        if setup_layout && root.join(MILESTONE_3_KEY_MARKER).is_file() {
            let (&vault, paths) = policy.vaults.first_key_value().ok_or_else(untrusted)?;
            let (principal, credential) = sharing_fixture_owner(
                vault,
                paths.first_imports.values().map(|folder| folder.operator),
                &policy.enrollments,
                |principal, record| {
                    policy
                        .shared_recipients
                        .allows_enrollment(vault, principal, record)
                },
            )
            .ok_or_else(untrusted)?;
            (principal, vault, credential)
        } else {
            let owner = match policy.enrollments.iter().next() {
                Some((&(principal, vault), &credential)) if setup_layout => {
                    (principal, vault, credential)
                }
                _ => (PRINCIPAL, COLLECTION.vault, CREDENTIAL),
            };
            if policy.enrollments.len() != 1
                || policy.enrollments.get(&(owner.0, owner.1)) != Some(&owner.2)
            {
                return Err(io::Error::other("unexpected disposable enrollment policy"));
            }
            owner
        };
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    if !paths.ledger.starts_with(root)
        || paths
            .collections
            .values()
            .any(|path| !path.starts_with(root))
    {
        return Err(io::Error::other(
            "fixture ledger or store outside its disposable directory",
        ));
    }
    // ADR 0776: exercise a fresh installed start over the existing encrypted state.
    if root.join("office-fixture-restart-locked").is_file() {
        return assemble(policy, None).map_err(fixture_error);
    }
    let mut ledger = windows_key::open(&paths.ledger, vault).map_err(fixture_error)?;
    let recipient = RecipientIdentity {
        vault,
        principal,
        record_id: credential,
        key_id: [15; 16],
        kind: RecipientKind::Credential,
    };
    let prf = [10; 32];
    let media_fixture = stage.join(MEDIA_FIXTURE_MARKER).is_file();
    if stage.join("enable-folder-first-import-fixture").is_file() {
        if media_fixture {
            return Err(io::Error::other("conflicting installed fixture markers"));
        }
        if paths.first_imports.is_empty() || (paths.folder_migrations.is_empty() && !setup_layout) {
            return Err(io::Error::other(
                "the folder-first fixture requires both import assignments",
            ));
        }
        // ponytail: leaked once per test process; the authenticator keeps a static rp.
        let rp_id: &'static str = match &paths.registration {
            Some(registration) if setup_layout => {
                Box::leak(registration.rp_id().to_owned().into_boxed_str())
            }
            _ => "mexasafe-folder-first-fixture.test",
        };
        let mut authenticator = SoftwareAuthenticator::from_folder_first_seed(
            recipient,
            rp_id,
            &ledger.folder_first_fixture_seed(),
        );
        match ledger.current(credential) {
            Ok(current) => {
                if !authenticator.restore_fixture_counter(&current, prf) {
                    return Err(io::Error::other(
                        "unexpected folder-first fixture credential",
                    ));
                }
                return assemble_with_presence_samples(policy, root, authenticator);
            }
            Err(crate::auth::ledger::Error::Revoked)
                if setup_layout && stage.join("enable-replacement-key-fixture").is_file() =>
            {
                // None leaves the revoked record locked. Never enroll over a tombstone.
                if let Some(id) = ledger
                    .reconcile_credential(principal, credential)
                    .map_err(fixture_error)?
                {
                    let current = ledger.current(id).map_err(fixture_error)?;
                    authenticator = SoftwareAuthenticator::replacement_key(
                        current.credential.recipient(),
                        rp_id,
                        &ledger.folder_first_fixture_seed(),
                    );
                    let input = current
                        .credential
                        .request([1; 32])
                        .map_err(fixture_error)?
                        .prf_input();
                    if !authenticator.restore_fixture_counter(&current, input) {
                        return Err(untrusted());
                    }
                }
                return assemble_with_presence_samples(policy, root, authenticator);
            }
            Err(crate::auth::ledger::Error::MissingCredential) => {}
            Err(error) => return Err(fixture_error(error)),
        }
        let dedicated = paths.first_imports.values().map(|folder| folder.collection);
        let existing = paths
            .folder_migrations
            .values()
            .map(|folder| folder.scope.collection);
        for collection in dedicated.chain(existing) {
            let (path, _) = collection_policy(&policy, collection)?;
            let store = Store::open(path, collection).map_err(fixture_error)?;
            let probe = CollectionKey::generate(collection).map_err(fixture_error)?;
            if !matches!(store.head(&probe), Ok(None)) {
                return Err(io::Error::other(
                    "the folder-first fixture requires an empty store",
                ));
            }
        }
        ledger
            .insert(authenticator.enrollment(prf))
            .map_err(fixture_error)?;
        return assemble_with_presence_samples(policy, root, authenticator);
    }
    let authenticator = SoftwareAuthenticator::new(recipient, "mexasafe-office-fixture.test");
    let (store_path, _) = collection_policy(&policy, COLLECTION)?;
    let mut store = Store::open(store_path, COLLECTION).map_err(fixture_error)?;
    let key = CollectionKey::generate(COLLECTION).map_err(fixture_error)?;
    let envelope = authenticator
        .recipient_key(prf)
        .wrap_collection(&key)
        .map_err(fixture_error)?;
    let media = media_fixture
        .then(|| media_fixture_document(stage))
        .transpose()?;
    let fixture_files = if let Some((ref file, _)) = media {
        std::slice::from_ref(file)
    } else {
        FIXTURE_FILES.as_slice()
    };
    let mut documents = Vec::new();
    for &(id, filename) in fixture_files {
        if (id, filename) == NOTE_FIXTURE_FILE {
            documents.push((id, filename, NOTE_FIXTURE_BYTES.to_vec()));
            continue;
        }
        let bytes = fs::read(stage.join(filename))?;
        let expected_content = if let Some((_, expected)) = media {
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            Some(digest) == crate::installed_policy::hex_bytes::<32>(expected)
        } else {
            bytes.starts_with(b"PK\x03\x04")
        };
        if !expected_content || bytes.len() >= 1_048_576 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        documents.push((id, filename, bytes));
    }
    if media.is_some_and(|(file, _)| file == MEDIA_FIXTURE_FILE)
        && stage
            .join("enable-installed-media-handoff-fixture")
            .is_file()
    {
        documents.push((8, "Handoff control.wav", documents[0].2.clone()));
    }
    ledger
        .insert(authenticator.enrollment(prf))
        .map_err(fixture_error)?;
    let mut entries = Vec::new();
    for (id, filename, bytes) in documents {
        let resource = ResourceId([id; 16]);
        let version = VersionId([id; 16]);
        let target = store
            .stage_object(
                &key,
                resource,
                version,
                bytes.len() as u64,
                bytes.as_slice(),
            )
            .map_err(fixture_error)?;
        ledger
            .set_resource(
                resource,
                CREDENTIAL,
                Resource {
                    name: Name::new(filename).map_err(fixture_error)?,
                    directories: Vec::new(),
                    collection: COLLECTION,
                    envelope,
                },
            )
            .map_err(fixture_error)?;
        entries.push(Entry {
            name: Name::new(filename).map_err(fixture_error)?,
            target,
        });
    }
    let manifest = ManifestId {
        directory: [13; 16],
        revision: [14; 16],
    };
    entries.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
    store
        .stage_directory(&key, manifest, &entries)
        .map_err(fixture_error)?;
    let initial = store.prepare(&key, None, manifest).map_err(fixture_error)?;
    store.publish(initial).map_err(fixture_error)?;
    if media_fixture {
        if stage
            .join("enable-installed-media-retention-audit")
            .is_file()
        {
            MEDIA_AUDIT
                .set((store_path.to_owned(), key))
                .map_err(|_| io::Error::other("media retention audit was already initialized"))?;
        }
        return assemble_with_presence_samples(policy, root, authenticator);
    }
    let audit_path = stage
        .join("enable-installed-office-save-audit")
        .is_file()
        .then(|| store_path.to_owned());
    let authenticator = Arc::new(Mutex::new(authenticator));
    let mut configuration = assemble(policy, Some(Arc::clone(&authenticator)))
        .map_err(|error| io::Error::other(format!("assemble installed broker: {error}")))?;
    if stage.join("enable-installed-office-app-opens").is_file() {
        // ADR 0776: select the test entry point of the pinned metadata worker.
        let profile = configuration
            .broker
            .document_profiles
            .get_mut(&super::ProfileId([0x13; 16]))
            .filter(|profile| !profile.allow_edit && !profile.allow_view)
            .ok_or_else(untrusted)?;
        profile.launch_policy.arguments = [
            "--exact",
            "location::installed_office_approved_file_opens",
            "--ignored",
            "--nocapture",
        ]
        .map(str::to_owned)
        .to_vec();
    }
    if let Some(path) = audit_path {
        // ADR 0776: retain the disposable key in memory until the service stops.
        SAVE_AUDIT
            .set((path, key))
            .map_err(|_| io::Error::other("Office save audit was already initialized"))?;
    }
    if stage.join("enable-installed-office-revocation").is_file() {
        PRESENCE_CONTROL
            .set((root.to_owned(), authenticator))
            .map_err(|_| io::Error::other("Office revocation control was already initialized"))?;
    }
    Ok(configuration)
}

fn sharing_fixture_owner(
    vault: VaultId,
    mut folder_owners: impl Iterator<Item = PrincipalId>,
    enrollments: &BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
    remote_recipient: impl Fn(PrincipalId, [u8; 16]) -> bool,
) -> Option<(PrincipalId, [u8; 16])> {
    let owner = folder_owners.next()?;
    if folder_owners.any(|principal| principal != owner) {
        return None;
    }
    let credential = *enrollments.get(&(owner, vault))?;
    if enrollments.iter().any(|(&(principal, id), &record)| {
        id != vault
            || (principal != owner
                && (record == credential || !remote_recipient(principal, record)))
    }) {
        return None;
    }
    Some((owner, credential))
}

#[test]
fn sharing_fixture_uses_folder_owner_and_accepts_only_distinct_remote_assignments() {
    let vault = VaultId([4; 16]);
    let owner = PrincipalId([3; 16]);
    let recipient = PrincipalId([1; 16]);
    let credential = [6; 16];
    let remote_record = [7; 16];
    let enrollments = BTreeMap::from([
        ((owner, vault), credential),
        ((recipient, vault), remote_record),
    ]);
    let remote = |principal, record| principal == recipient && record == remote_record;

    assert_eq!(
        sharing_fixture_owner(vault, [owner, owner].into_iter(), &enrollments, remote),
        Some((owner, credential))
    );
    assert_eq!(
        sharing_fixture_owner(vault, [owner, recipient].into_iter(), &enrollments, remote),
        None
    );
    assert_eq!(
        sharing_fixture_owner(vault, [owner].into_iter(), &enrollments, |_, _| false),
        None
    );
    let duplicate = BTreeMap::from([
        ((owner, vault), credential),
        ((recipient, vault), credential),
    ]);
    assert_eq!(
        sharing_fixture_owner(vault, [owner].into_iter(), &duplicate, |_, _| true),
        None
    );
    assert_eq!(
        sharing_fixture_owner(vault, std::iter::empty(), &enrollments, remote),
        None
    );
}

fn prepare_shared_recipient(policy: super::Policy, root: &Path) -> io::Result<Configuration> {
    let mut recipients = policy.shared_client_enrollments.values();
    let recipient = *recipients.next().ok_or_else(untrusted)?;
    if recipients.next().is_some() || policy.shared_listener.is_some() {
        return Err(untrusted());
    }
    let paths = policy.vaults.get(&recipient.vault).ok_or_else(untrusted)?;
    if !paths.ledger.starts_with(root) {
        return Err(untrusted());
    }
    let registration = paths.registration.as_ref().ok_or_else(untrusted)?;
    let ledger = windows_key::open(&paths.ledger, recipient.vault).map_err(fixture_error)?;
    let rp_id = Box::leak(registration.rp_id().to_owned().into_boxed_str());
    let mut authenticator = SoftwareAuthenticator::from_folder_first_seed(
        recipient,
        rp_id,
        &ledger.folder_first_fixture_seed(),
    );
    match ledger.current(recipient.record_id) {
        Ok(current) => {
            let prf = current.request([1; 32]).map_err(fixture_error)?.prf_input();
            if !authenticator.restore_fixture_counter(&current, prf) {
                return Err(untrusted());
            }
        }
        Err(crate::auth::ledger::Error::MissingCredential) => {}
        Err(error) => return Err(fixture_error(error)),
    }
    authenticator.track_remote_assertions(&root.join("ms3-fixture-assertion-counters"))?;
    assemble_with_presence_samples(policy, root, authenticator)
}

fn assemble_with_presence_samples(
    policy: super::Policy,
    root: &Path,
    mut authenticator: SoftwareAuthenticator,
) -> io::Result<Configuration> {
    if root.join(MILESTONE_3_KEY_MARKER).is_file()
        && (root.join(KEY_REMOVED).try_exists()? || root.join(REMOVE_KEY_REQUEST).try_exists()?)
    {
        authenticator.start_with_key_removed();
    }
    let authenticator = Arc::new(Mutex::new(authenticator));
    let configuration =
        assemble(policy, Some(Arc::clone(&authenticator))).map_err(fixture_error)?;
    PRESENCE_CONTROL
        .set((root.to_owned(), authenticator))
        .map_err(|_| io::Error::other("fixture presence control was already initialized"))?;
    FOLDER_FIRST_NEXT_SAMPLE
        .set(AtomicU64::new(0))
        .map_err(|_| io::Error::other("fixture sample schedule was already initialized"))?;
    Ok(configuration)
}

pub(in crate::host) fn poll_office_fixture_control(
    authority: &crate::coordinator::Coordinator,
) -> io::Result<()> {
    let Some((root, authenticator)) = PRESENCE_CONTROL.get() else {
        return Ok(());
    };
    // ADR 0776: only the protected VM runner can signal the software authenticator.
    if root.join("office-fixture-audit-now").is_file() {
        fs::remove_file(root.join("office-fixture-audit-now"))?;
        report_office_fixture_saves()?;
    }
    let probe = root.join("office-fixture-companion-lease");
    if probe.is_file() {
        let request = fs::read_to_string(&probe)?;
        fs::remove_file(probe)?;
        let report = match verify_companion_lease(root, &request) {
            Ok(report) => report,
            Err(error) => format!("CompanionLeaseError={error}"),
        };
        fs::write(root.join("office-fixture-companion-lease-result"), report)?;
    }
    let milestone_3 = root.join(MILESTONE_3_KEY_MARKER).is_file();
    let remove_key = root.join(REMOVE_KEY_REQUEST);
    let removed = root.join(KEY_REMOVED);
    let remove_requested = remove_key.is_file();
    if remove_requested {
        if !milestone_3 {
            fs::remove_file(&remove_key)?;
        }
        if milestone_3 || !removed.exists() {
            authenticator
                .lock()
                .map_err(fixture_error)?
                .remove_fixture_key(authority)
                .map_err(fixture_error)?;
            fs::write(&removed, b"removed")?;
        }
        if milestone_3 {
            fs::remove_file(remove_key)?;
        }
    }
    let reinsert_key = root.join("ms3-fixture-reinsert-key");
    if milestone_3 && reinsert_key.is_file() {
        fs::remove_file(reinsert_key)?;
        // A simultaneous remove request wins; the runner can explicitly
        // reinsert after observing the removal acknowledgement.
        if !remove_requested && removed.is_file() {
            let mut authenticator = authenticator.lock().map_err(fixture_error)?;
            fs::remove_file(removed)?;
            authenticator.reinsert_fixture_key();
        }
    }
    if let Some(next_sample) = FOLDER_FIRST_NEXT_SAMPLE.get() {
        let now = authority.now();
        if now >= next_sample.load(Ordering::Relaxed) {
            next_sample.store(now.saturating_add(5_000), Ordering::Relaxed);
            // A connected simulator supplies periodic observations like the USB watcher.
            // An expired connection stays expired until the fixture is restarted.
            let _ = authenticator
                .lock()
                .map_err(fixture_error)?
                .sample_connected(authority);
        }
    }
    Ok(())
}

fn verify_companion_lease(root: &Path, request: &str) -> io::Result<String> {
    let fields: Vec<_> = request.split_ascii_whitespace().collect();
    let (operator_sid, session, companion_sid, mode) = match fields.as_slice() {
        [operator_sid, session, companion_sid] => (operator_sid, session, companion_sid, ""),
        [
            operator_sid,
            session,
            companion_sid,
            mode @ ("desktop" | "station" | "storage"),
        ] => (operator_sid, session, companion_sid, *mode),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let session = session.parse().map_err(fixture_error)?;
    let (lease, token) = LeaseConnection::acquire(
        &OpenRequest {
            operator_sid,
            session,
            workspace: None,
        },
        Instant::now() + Duration::from_secs(45),
    )
    .map_err(fixture_error)?;
    let logon = NativeLogon::from_primary(token.as_handle()).map_err(fixture_error)?;
    let actual_sid = token_user_sid(token.as_handle()).map_err(fixture_error)?;
    if actual_sid != *companion_sid || actual_sid == *operator_sid || logon.session() != session {
        return Err(io::Error::other(
            "companion primary token identity mismatch",
        ));
    }
    if mode == "station" {
        let snapshot = fs::read_to_string(root.join("office-fixture-station-sddl"))?;
        let result = crate::isolation::windows::station_fixture::compare(
            token.as_handle(),
            snapshot.trim(),
        )?;
        return Ok(format!("AuthenticatedCompanionLease=True;{result}"));
    }
    if mode == "storage" {
        let result = crate::isolation::windows::storage_fixture::compare(
            token.as_handle(),
            &root.join("office-fixture-storage"),
        )?;
        return Ok(format!("AuthenticatedCompanionLease=True;{result}"));
    }
    if mode == "desktop" {
        lease
            .prepare_desktop(
                DesktopRequest {
                    access: DesktopAccess::Approval,
                    labels: DesktopLabels {
                        application: "Mexasafe qualification",
                        folder: "Synthetic fixture",
                    },
                },
                Instant::now() + Duration::from_secs(15),
            )
            .map_err(|error| io::Error::other(format!("desktop preparation: {error:?}")))?;
        return Ok("AuthenticatedCompanionLease=True;ProtectedDesktopReady=True".to_owned());
    }
    Ok("AuthenticatedCompanionLease=True".to_owned())
}

pub(in crate::host) fn report_office_fixture_saves() -> io::Result<()> {
    if let Some((path, key)) = MEDIA_AUDIT.get() {
        let (stage, root) = disposable_stage()?;
        let (file, digest) = media_fixture_document(&stage)?;
        let report =
            match read_retained_media(path, key, file, digest, media_save_fixture_enabled()) {
                Ok(report) => report,
                Err(error) => format!("audit-error\t{error}\n"),
            };
        return fs::write(root.join("media-retention-audit.txt"), report);
    }
    let Some((path, key)) = SAVE_AUDIT.get() else {
        return Ok(());
    };
    let (_, root) = disposable_stage()?;
    let report = match read_saved_revisions(path, key, &root) {
        Ok(report) => report,
        Err(error) => format!("audit-error\t{error}\n"),
    };
    fs::write(root.join("office-save-audit.txt"), report)
}

fn media_fixture_document(stage: &Path) -> io::Result<((u8, &'static str), &'static str)> {
    match (
        stage.join(NOTE_FIXTURE_MARKER).is_file(),
        stage.join(PDF_FIXTURE_MARKER).is_file(),
    ) {
        (true, false) => Ok((NOTE_FIXTURE_FILE, NOTE_FIXTURE_SHA256)),
        (false, true) => Ok((PDF_FIXTURE_FILE, PDF_FIXTURE_SHA256)),
        (false, false) => Ok((MEDIA_FIXTURE_FILE, MEDIA_FIXTURE_SHA256)),
        (true, true) => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

fn read_retained_media(
    path: &Path,
    key: &CollectionKey,
    file: (u8, &str),
    digest: &str,
    saved: bool,
) -> io::Result<String> {
    let store = Store::open(path, COLLECTION).map_err(fixture_error)?;
    let head = store
        .head(key)
        .map_err(fixture_error)?
        .ok_or_else(untrusted)?;
    let (id, _) = file;
    if saved && file == MEDIA_FIXTURE_FILE {
        if head.sequence != 2 {
            return Err(io::Error::other(
                "media fixture requires one saved revision",
            ));
        }
        let original = store.head_at(key, 1).map_err(fixture_error)?;
        audit_media_revision(&store, key, original.root, file, true, digest)?;
        audit_media_revision(
            &store,
            key,
            head.root,
            file,
            false,
            MEDIA_FIXTURE_SAVED_SHA256,
        )?;
        return Ok(format!(
            "head\t2\n{id}\toriginal\t{MEDIA_FIXTURE_SHA256}\n{id}\tsaved\t{MEDIA_FIXTURE_SAVED_SHA256}\n"
        ));
    }
    audit_media_revision(&store, key, head.root, file, true, digest)?;
    Ok(format!("head\t{}\n{id}\t{digest}\n", head.sequence))
}

fn audit_media_revision(
    store: &Store,
    key: &CollectionKey,
    root: ManifestId,
    file: (u8, &str),
    original: bool,
    expected_sha256: &str,
) -> io::Result<()> {
    let (id, filename) = file;
    let entries = store.read_directory(key, root).map_err(fixture_error)?;
    let entry = entries
        .iter()
        .find(|entry| entry.name.as_str() == filename)
        .ok_or_else(untrusted)?;
    let Target::File {
        object,
        version,
        length,
        ..
    } = &entry.target
    else {
        return Err(untrusted());
    };
    if *object != ResourceId([id; 16])
        || (*version == VersionId([id; 16])) != original
        || *length >= 1_048_576
    {
        return Err(untrusted());
    }
    let mut bytes = Vec::new();
    store
        .read_object(key, &entry.target, &mut bytes)
        .map_err(fixture_error)?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if Some(digest) != crate::installed_policy::hex_bytes::<32>(expected_sha256) {
        return Err(untrusted());
    }
    Ok(())
}

fn read_saved_revisions(path: &Path, key: &CollectionKey, root: &Path) -> io::Result<String> {
    use std::fmt::Write;

    let store = Store::open(path, COLLECTION).map_err(fixture_error)?;
    let head = store
        .head(key)
        .map_err(fixture_error)?
        .ok_or_else(untrusted)?;
    let entries = store
        .read_directory(key, head.root)
        .map_err(fixture_error)?;
    let mut report = format!("head\t{}\n", head.sequence);
    for (id, filename) in FIXTURE_FILES {
        let entry = entries
            .iter()
            .find(|entry| entry.name.as_str() == filename)
            .ok_or_else(untrusted)?;
        let Target::File {
            object,
            version,
            length,
            ..
        } = &entry.target
        else {
            return Err(untrusted());
        };
        if *object != ResourceId([id; 16]) || *length > 1_048_576 {
            return Err(untrusted());
        }
        if *version == VersionId([id; 16]) {
            writeln!(report, "{id}\tunchanged").unwrap();
            continue;
        }
        let mut bytes = Vec::new();
        store
            .read_object(key, &entry.target, &mut bytes)
            .map_err(fixture_error)?;
        // ADR 0776: the runner checks the synthetic package in the service's private lab directory.
        fs::write(root.join(format!("office-save-{id}.zip")), bytes)?;
        writeln!(report, "{id}\tdecrypted").unwrap();
    }
    Ok(report)
}

fn fixture_error(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("installed Office fixture: {error:?}"))
}

#[test]
#[ignore = "requires the signed-in Office VM user and its running installed broker fixture"]
fn installed_office_folder_client() {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::{FolderOpen, OpenReceipt, OpenState},
        windows::{request_machine_folder_open, request_machine_observe_open},
    };

    // ADR 0776: check the real broker receipt from the signed-in account after intake.
    disposable_stage().unwrap();
    let id = || {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        RequestId(id)
    };
    let request = id();
    let session = request_machine_folder_open(
        FolderOpen {
            id: request,
            vault: COLLECTION.vault,
            profile: Some(super::ProfileId([0x13; 16])),
            resources: &[[7; 16], [8; 16]],
        },
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap()
    .outcome
    .unwrap();
    let receipt = OpenReceipt { request, session };
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let state =
            request_machine_observe_open(id(), receipt, Instant::now() + Duration::from_secs(2))
                .unwrap()
                .unwrap()
                .state;
        if state == OpenState::Active {
            eprintln!("Installed Office fixture folder became Active");
            return;
        }
        assert!(
            !state.is_terminal() && Instant::now() < deadline,
            "Installed Office fixture folder ended or timed out at {state:?}"
        );
        std::thread::sleep(Duration::from_millis(150));
    }
}
