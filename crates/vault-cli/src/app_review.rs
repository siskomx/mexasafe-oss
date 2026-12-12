//! Prepare an app candidate for administrator review.

use std::{io::Read, path::Path};

use sha2::{Digest, Sha256};
#[cfg(windows)]
use vault_protocol::broker::app_review::Candidate;
use vault_protocol::{
    ResourceId, VaultId,
    broker::{Mode, app_review::Kind, export::valid_windows_file_name, import::valid_source_path},
};

use crate::local_volume::open_local_file;

#[derive(Clone, Copy)]
pub enum Scope {
    AdministratorChoice,
    File(ResourceId),
    Folder([u8; 16]),
}

#[cfg(windows)]
pub fn registered_executable_is_available(path: &str) -> bool {
    let file = Path::new(path);
    valid_source_path(path)
        && file
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        && file
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(valid_windows_file_name)
        && open_local_file(file).is_ok()
}

fn inspect(path: &str) -> Result<(Kind, String, [u8; 32]), &'static str> {
    let file = Path::new(path);
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| valid_windows_file_name(name));
    let Some(name) = name.filter(|_| {
        valid_source_path(path)
            && file.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("msi")
            })
    }) else {
        return Err("Choose a Windows .exe or .msi on a local drive.");
    };
    let installer = file
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"));
    let kind = if installer {
        Kind::Installer
    } else {
        Kind::Executable
    };
    let mut image =
        open_local_file(file).map_err(|_| "Could not open this local app file for review.")?;
    let mut sha256 = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = image
            .read(&mut buffer)
            .map_err(|_| "Could not hash this app file.")?;
        if count == 0 {
            break;
        }
        sha256.update(&buffer[..count]);
    }
    Ok((kind, name.to_owned(), sha256.finalize().into()))
}

#[cfg(windows)]
pub fn folder_candidate(
    collection: [u8; 16],
    mode: Mode,
    path: &str,
) -> Result<Candidate<String>, &'static str> {
    let (kind, name, digest) = inspect(path)?;
    let candidate = Candidate {
        collection,
        digest,
        kind,
        mode,
        name,
    };
    candidate
        .encode(&mut Vec::new())
        .map_err(|_| "Choose a protected folder and a local app with a supported filename.")?;
    Ok(candidate)
}

pub fn draft(vault: VaultId, scope: Scope, mode: Mode, path: &str) -> Result<String, &'static str> {
    let (kind, name, digest) = inspect(path)?;
    let candidate = match kind {
        Kind::Executable => "Executable",
        Kind::Installer => "Installer package",
    };
    let requested_access = match mode {
        Mode::View => "View only",
        Mode::Edit => "View and edit",
    };
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let scope = match scope {
        Scope::AdministratorChoice => "Protected folders: administrator to specify".to_owned(),
        Scope::File(resource) => format!("File ID: {:032x}", u128::from_be_bytes(resource.0)),
        Scope::Folder(collection) if collection != [0; 16] => format!(
            "Protected folder collection ID: {:032x}\r\nKey generation: verify against the reviewed policy.",
            u128::from_be_bytes(collection)
        ),
        Scope::Folder(_) => return Err("Choose a protected folder for review."),
    };
    let mut request = format!(
        "Mexasafe app approval request\r\n{candidate}: {name}\r\nSHA-256: {digest}\r\nVault ID: {:032x}\r\n{scope}\r\nRequested access: {requested_access}",
        u128::from_be_bytes(vault.0)
    );
    if kind == Kind::Installer {
        request.push_str(
            "\r\nApproval target: verify the installed executable before granting access.",
        );
    }
    Ok(request)
}

#[cfg(windows)]
pub fn send(
    request: vault_protocol::broker::app_review::Request<'_>,
) -> Result<vault_protocol::broker::app_review::Reply, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        RequestId,
        broker::Refusal,
        windows::{BrokerOpenError, request_machine_app_review},
    };
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not prepare the app approval request.")?;
    if id == [0; 16] {
        return Err("Could not prepare the app approval request.");
    }
    match request_machine_app_review(
        RequestId(id),
        request,
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(Refusal::Denied)) => {
            Err("The service denied app approval requests for this folder or vault.")
        }
        Ok(Err(Refusal::Unavailable)) => {
            Err("The service could not process the app approval request.")
        }
        Err(BrokerOpenError::BeforeSubmission(_)) => {
            Err("Could not contact the installed Mexasafe service.")
        }
        Err(BrokerOpenError::Unconfirmed(_)) => Err(
            "The service reply was unconfirmed. Check App approval requests before submitting again.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn registered_picker_requires_an_available_local_executable() {
        let executable = std::env::current_exe().unwrap();
        let missing = executable.join("missing.exe");

        assert!(registered_executable_is_available(
            executable.to_str().unwrap()
        ));
        assert!(!registered_executable_is_available(
            missing.to_str().unwrap()
        ));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the disposable folder-first Windows broker and its limited operator"]
    fn folder_first_host_app_request_fixture() {
        use vault_protocol::broker::app_review::{Reply, Request, State};

        let setting = |name| std::env::var(name).unwrap();
        let vault = VaultId([4; 16]);
        let sole_word = std::env::var_os("MEXASAFE_FIXTURE_SOLE_WORD").is_some();
        let sole_reader = std::env::var("MEXASAFE_FIXTURE_SOLE_READER").ok();
        let candidates = [
            (
                [0x21; 16],
                if sole_word { Mode::Edit } else { Mode::View },
                sole_reader
                    .clone()
                    .unwrap_or_else(|| setting("MEXASAFE_FIXTURE_WORD")),
            ),
            ([0x21; 16], Mode::Edit, setting("MEXASAFE_FIXTURE_EXCEL")),
            ([0x22; 16], Mode::View, setting("MEXASAFE_FIXTURE_MSI")),
        ]
        .map(|(collection, mode, path)| folder_candidate(collection, mode, &path).unwrap());
        let expected = match setting("MEXASAFE_FIXTURE_APP_PHASE").as_str() {
            "Submit" => {
                for candidate in &candidates {
                    assert_eq!(
                        send(Request::Submit {
                            vault,
                            candidate: candidate.as_borrowed()
                        })
                        .unwrap(),
                        Reply::Accepted
                    );
                }
                State::Pending
            }
            "Published" => State::Published,
            _ => panic!("unknown disposable app review phase"),
        };
        let Reply::Page {
            entries,
            more: false,
        } = send(Request::List { vault, after: None }).unwrap()
        else {
            panic!("expected the disposable account's complete review list");
        };
        assert_eq!(entries.len(), candidates.len());
        let mut rows = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            let entry = entries
                .iter()
                .find(|entry| &entry.candidate == candidate)
                .unwrap();
            let state = if expected == State::Published
                && index == 2
                && std::env::var_os("MEXASAFE_FIXTURE_EXPECT_DECLINE").is_some()
            {
                State::Declined
            } else if (sole_word || sole_reader.is_some()) && index > 0 {
                State::Pending
            } else {
                expected
            };
            assert_eq!(entry.state, state, "{}", entry.candidate.name);
            rows.push(format!("{:032x}", u128::from_be_bytes(entry.ticket.0)));
        }
        std::fs::write(setting("MEXASAFE_FIXTURE_APP_REPORT"), rows.join("\n")).unwrap();
        if expected == State::Published && std::env::var_os("MEXASAFE_FIXTURE_ROOT_LIMIT").is_some()
        {
            use vault_protocol::broker::resources::Request;

            let mut page =
                crate::request_metadata_resources(Request { vault, after: None }).unwrap();
            let mut count = page.entries.len();
            while page.more {
                let after = page.entries.last().unwrap().resource;
                page = crate::request_metadata_resources(Request {
                    vault,
                    after: Some(after),
                })
                .unwrap();
                count += page.entries.len();
            }
            assert_eq!(count, vault_protocol::folder::MAX_FILES + 2);
            println!("Dedicated root fixture vault metadata count: {count}");
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the disposable folder-first Windows broker and its limited operator"]
    fn folder_first_host_scoped_intake_fixture() {
        use std::time::{Duration, Instant};
        use vault_protocol::RequestId;
        use vault_protocol::broker::{MigratedFolderOpen, OpenReceipt, OpenState};
        use vault_protocol::windows::request_machine_scoped_explorer_migrated_folder_open;

        let request = MigratedFolderOpen {
            id: RequestId([0x91; 16]),
            vault: VaultId([4; 16]),
            collection: [0x21; 16],
            profile: None,
            anchor: None,
        };
        let started = Instant::now();
        let result = request_machine_scoped_explorer_migrated_folder_open(
            request,
            started + Duration::from_secs(6),
        );
        eprintln!(
            "Scoped Explorer intake after {:?}: {result:?}",
            started.elapsed()
        );
        let reply = result.unwrap();
        let session = reply.outcome.unwrap();
        let receipt = OpenReceipt {
            request: reply.id,
            session,
        };
        let require_active = |receipt| {
            let deadline = Instant::now() + Duration::from_secs(12);
            while !matches!(crate::request_open_state(receipt), Ok(OpenState::Active)) {
                assert!(
                    Instant::now() < deadline,
                    "scoped Explorer receipt never activated"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        if std::env::var_os("MEXASAFE_FIXTURE_IDLE_PRESENCE").is_some() {
            require_active(receipt);
            std::thread::sleep(Duration::from_secs(62));
            assert_eq!(crate::request_open_state(receipt), Ok(OpenState::Active));
            let second = request_machine_scoped_explorer_migrated_folder_open(
                MigratedFolderOpen {
                    id: RequestId([0x92; 16]),
                    collection: [0x22; 16],
                    ..request
                },
                Instant::now() + Duration::from_secs(6),
            )
            .unwrap();
            let second = OpenReceipt {
                request: second.id,
                session: second.outcome.unwrap(),
            };
            assert_ne!(receipt.session, second.session);
            require_active(second);
            assert_eq!(crate::request_open_state(receipt), Ok(OpenState::Active));
            eprintln!(
                "Scoped Explorer idle presence: both scopes active after 62 seconds without a new request to the first scope"
            );
        } else if std::env::var_os("MEXASAFE_FIXTURE_TRACE_SHELL").is_some() {
            require_active(receipt);
            let (finished, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = finished.send(crate::migration_link::open_explorer_vault(Some(session)));
            });
            eprintln!(
                "Scoped Shell: opening result {:?}",
                result.recv_timeout(Duration::from_secs(12))
            );
        }
    }

    #[test]
    fn review_draft_has_the_exact_digest_and_opaque_file_scope() {
        let image = std::env::current_exe().unwrap();
        let vault = VaultId([1; 16]);
        let resource = ResourceId([2; 16]);
        let text = draft(
            vault,
            Scope::File(resource),
            Mode::Edit,
            image.to_str().unwrap(),
        )
        .unwrap();
        let expected: String = Sha256::digest(std::fs::read(&image).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(text.contains(&format!("SHA-256: {expected}\r\n")));
        assert!(text.contains("Vault ID: 01010101010101010101010101010101\r\n"));
        assert!(text.contains("File ID: 02020202020202020202020202020202\r\n"));
        assert!(text.ends_with("Requested access: View and edit"));
        assert!(!text.contains(image.parent().unwrap().to_str().unwrap()));
        assert!(
            draft(
                vault,
                Scope::File(resource),
                Mode::View,
                r"\\remote\share\candidate.exe"
            )
            .is_err()
        );
        assert!(
            draft(
                vault,
                Scope::AdministratorChoice,
                Mode::View,
                r"C:\candidate.txt"
            )
            .is_err()
        );
    }

    #[test]
    fn installer_draft_requires_the_installed_executable_and_a_folder_scope() {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let directory =
            std::env::temp_dir().join(format!("mexasafe-{:032x}", u128::from_be_bytes(nonce)));
        std::fs::create_dir(&directory).unwrap();
        let package = directory.join("candidate.MSI");
        std::fs::write(&package, b"synthetic installer").unwrap();
        let result = draft(
            VaultId([1; 16]),
            Scope::AdministratorChoice,
            Mode::View,
            package.to_str().unwrap(),
        );
        let folder = draft(
            VaultId([1; 16]),
            Scope::Folder([3; 16]),
            Mode::Edit,
            package.to_str().unwrap(),
        )
        .unwrap();
        std::fs::remove_file(package).unwrap();
        std::fs::remove_dir(directory).unwrap();
        let text = result.unwrap();
        assert!(text.contains("Installer package: candidate.MSI\r\n"));
        assert!(text.contains("Protected folders: administrator to specify\r\n"));
        assert!(text.ends_with("verify the installed executable before granting access."));
        assert!(!text.contains("File ID:"));
        assert!(
            folder.contains("Protected folder collection ID: 03030303030303030303030303030303\r\n")
        );
        assert!(folder.contains("Key generation: verify against the reviewed policy."));
        assert!(folder.contains("Requested access: View and edit"));
        assert!(!folder.contains("File ID:"));
    }
}
