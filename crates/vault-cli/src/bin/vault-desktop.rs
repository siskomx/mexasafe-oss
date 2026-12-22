//! Desktop entry point for the installed Mexasafe broker.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(any(windows, test))]
use std::ffi::OsStr;
#[cfg(any(windows, test))]
use vault_protocol::{ProfileId, ResourceId, SessionId, VaultId};

#[cfg(any(windows, test))]
#[derive(Debug, Eq, PartialEq)]
struct FolderLaunch {
    vault: VaultId,
    profile: Option<ProfileId>,
    scope: FolderLaunchScope,
    presentation: FolderPresentation,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FolderPresentation {
    Desktop,
    OpenInExplorer,
    MigrationReview,
}

#[cfg(windows)]
impl FolderPresentation {
    fn uses_explorer(self) -> bool {
        self == Self::OpenInExplorer
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Eq, PartialEq)]
enum FolderLaunchScope {
    Resources(Vec<[u8; 16]>),
    Migrated {
        collection: [u8; 16],
        anchor: Option<ResourceId>,
    },
}

#[cfg(any(windows, test))]
#[derive(Debug, Eq, PartialEq)]
enum Startup {
    #[cfg(all(windows, test))]
    HandoffFixture(VaultId, ResourceId, ProfileId),
    #[cfg(all(windows, debug_assertions, feature = "desktop-demo"))]
    Demo,
    ExplorerUnlock,
    ExplorerSetup {
        return_scope: bool,
    },
    ExplorerImportedFolders {
        return_scope: bool,
    },
    ExplorerAppRequirements(VaultId, [u8; 16]),
    ExplorerAppReviewStatus(VaultId, [u8; 16]),
    ExplorerAddFiles(VaultId, ResourceId),
    ExplorerVersionHistory(VaultId, ResourceId),
    ExplorerAddToMexasafe(VaultId, ResourceId),
    ExplorerAddToFolder(VaultId, SessionId),
    Folder(FolderLaunch),
    VaultFolder(VaultId),
    File(VaultId, ResourceId),
}

#[cfg(any(windows, test))]
fn parse_startup<T: AsRef<OsStr>>(arguments: &[T]) -> Result<Option<Startup>, &'static str> {
    use vault_cli::identifier;

    if let Some(command) = arguments.first().map(AsRef::as_ref)
        && (command == "--explorer-app-requirements"
            || command == "--explorer-app-review-status"
            || command == "--explorer-add-files"
            || command == "--explorer-version-history"
            || command == "--explorer-add-to-mexasafe"
            || command == "--explorer-add-to-folder")
    {
        let [_, vault, target] = arguments else {
            return Err("Supply the vault and protected destination IDs.");
        };
        let nonzero = |text: &OsStr| identifier(text).filter(|id| *id != [0; 16]);
        let vault = VaultId(nonzero(vault.as_ref()).ok_or("Invalid vault ID.")?);
        let target = nonzero(target.as_ref()).ok_or("Invalid protected destination ID.")?;
        return Ok(Some(if command == "--explorer-add-files" {
            Startup::ExplorerAddFiles(vault, ResourceId(target))
        } else if command == "--explorer-version-history" {
            Startup::ExplorerVersionHistory(vault, ResourceId(target))
        } else if command == "--explorer-add-to-mexasafe" {
            Startup::ExplorerAddToMexasafe(vault, ResourceId(target))
        } else if command == "--explorer-add-to-folder" {
            Startup::ExplorerAddToFolder(vault, SessionId(target))
        } else if command == "--explorer-app-review-status" {
            Startup::ExplorerAppReviewStatus(vault, target)
        } else {
            Startup::ExplorerAppRequirements(vault, target)
        }));
    }

    if let Some(command) = arguments.first().map(AsRef::as_ref)
        && (command == "--explorer-setup" || command == "--explorer-imported-folders")
    {
        let return_scope = match arguments {
            [_] => false,
            [_, mode] if mode.as_ref() == "--return-scope" => true,
            _ => return Err("This Explorer action does not take a path or vault ID."),
        };
        return Ok(Some(if command == "--explorer-setup" {
            Startup::ExplorerSetup { return_scope }
        } else {
            Startup::ExplorerImportedFolders { return_scope }
        }));
    }

    if arguments
        .first()
        .is_some_and(|arg| arg.as_ref() == "--explorer-unlock")
    {
        return if arguments.len() == 1 {
            Ok(Some(Startup::ExplorerUnlock))
        } else {
            Err("Explorer unlock does not take a path or file ID.")
        };
    }
    if arguments
        .first()
        .is_some_and(|arg| arg.as_ref() == "--mexasafe-folder")
    {
        let [_, vault] = arguments else {
            return Err("Supply exactly one vault ID for the Mexasafe folder.");
        };
        let vault = identifier(vault.as_ref())
            .filter(|id| *id != [0; 16])
            .map(VaultId)
            .ok_or("Invalid vault ID.")?;
        return Ok(Some(Startup::VaultFolder(vault)));
    }
    if arguments
        .first()
        .is_none_or(|arg| arg.as_ref() != "--protected-file")
    {
        return parse_launch(arguments).map(|folder| folder.map(Startup::Folder));
    }
    let [_, vault, resource] = arguments else {
        return Err("Supply exactly one vault ID and one protected file ID.");
    };
    let nonzero = |text: &OsStr| identifier(text).filter(|id| *id != [0; 16]);
    let vault = VaultId(nonzero(vault.as_ref()).ok_or("Invalid vault ID.")?);
    let resource = ResourceId(nonzero(resource.as_ref()).ok_or("Invalid protected file ID.")?);
    Ok(Some(Startup::File(vault, resource)))
}

#[cfg(any(windows, test))]
fn parse_launch<T: AsRef<OsStr>>(arguments: &[T]) -> Result<Option<FolderLaunch>, &'static str> {
    use vault_cli::{folder_resource_ids, identifier};

    let (command, vault, rest) = match arguments {
        [] => return Ok(None),
        [command, vault, rest @ ..]
            if command.as_ref() == "--folder-open"
                || command.as_ref() == "--migrated-folder-open"
                || command.as_ref() == "--explorer-migrated-folder-open"
                || command.as_ref() == "--migration-status" =>
        {
            (command.as_ref(), vault, rest)
        }
        _ => return Err("Invalid protected folder shortcut."),
    };
    let vault = identifier(vault.as_ref())
        .filter(|id| *id != [0; 16])
        .map(VaultId)
        .ok_or("Invalid vault ID.")?;
    let (profile, resources) = match rest {
        [flag, profile, resources @ ..] if flag.as_ref() == "--profile" => (
            Some(
                identifier(profile.as_ref())
                    .filter(|id| *id != [0; 16])
                    .map(ProfileId)
                    .ok_or("Invalid metadata profile ID.")?,
            ),
            resources,
        ),
        resources => (None, resources),
    };
    let scope = if command != "--folder-open" {
        let (collection, anchor) = match resources {
            [collection] => (collection, None),
            [collection, flag, anchor] if flag.as_ref() == "--anchor" => (
                collection,
                Some(ResourceId(
                    identifier(anchor.as_ref())
                        .filter(|id| *id != [0; 16])
                        .ok_or("Invalid mapped file ID.")?,
                )),
            ),
            _ => {
                return Err(
                    "Supply the migrated folder's collection ID and an optional mapped file ID.",
                );
            }
        };
        FolderLaunchScope::Migrated {
            collection: identifier(collection.as_ref())
                .filter(|id| *id != [0; 16])
                .ok_or("Invalid collection ID.")?,
            anchor,
        }
    } else {
        FolderLaunchScope::Resources(folder_resource_ids(resources)?)
    };
    Ok(Some(FolderLaunch {
        vault,
        profile,
        scope,
        presentation: if command == "--migration-status" {
            FolderPresentation::MigrationReview
        } else if command == "--explorer-migrated-folder-open" {
            FolderPresentation::OpenInExplorer
        } else {
            FolderPresentation::Desktop
        },
    }))
}

// Both alternatives are static UTF-16 strings. Native dialogs may retain
// the pointer for their entire modal lifetime, including nested callbacks.
#[cfg(windows)]
macro_rules! localized_wide {
    ($english:literal, $spanish:literal) => {
        if crate::window::home::spanish() {
            windows_sys::core::w!($spanish)
        } else {
            windows_sys::core::w!($english)
        }
    };
}

// Keep interpolated messages checked by the compiler in both languages.
#[cfg(windows)]
macro_rules! localized_format {
    ($english:literal, $spanish:literal $(, $value:expr)* $(,)?) => {
        if crate::window::home::spanish() {
            format!($spanish $(, $value)*)
        } else {
            format!($english $(, $value)*)
        }
    };
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/appearance.rs"]
mod appearance;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/window.rs"]
mod window;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/location.rs"]
mod location;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/dialogs.rs"]
mod dialogs;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/enrollment.rs"]
mod enrollment;

#[cfg(windows)]
#[path = "desktop/first_import.rs"]
mod first_import;

#[cfg(windows)]
#[path = "desktop/file_copy.rs"]
mod file_copy;

#[cfg(windows)]
#[path = "desktop/file_actions.rs"]
mod file_actions;

#[cfg(windows)]
#[path = "desktop/recovery.rs"]
mod recovery;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "desktop/sharing.rs"]
mod sharing;

#[cfg(windows)]
fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match location::restricted_execution() {
        #[cfg(all(debug_assertions, feature = "desktop-demo"))]
        Ok(false) if arguments.is_empty() => window::run(Some(Startup::Demo)),
        // The daily backup task that setup creates (ADR 0817).
        Ok(false) if arguments.len() == 2 && arguments[0] == "--scheduled-backup" => {
            match vault_cli::identifier(&arguments[1]) {
                Some(vault) => window::backup_copies::scheduled(VaultId(vault)),
                None => ExitCode::FAILURE,
            }
        }
        Ok(false)
            if arguments.len() == 1
                && matches!(
                    arguments[0].to_str(),
                    Some("--setup-en" | "--setup-es" | "--restore-en" | "--restore-es")
                ) =>
        {
            let mode = arguments[0].to_string_lossy();
            window::guided(mode.ends_with("-es"), mode.starts_with("--restore"))
        }
        Ok(false) => match parse_startup(&arguments) {
            Ok(startup) => window::run(startup),
            Err(message) => window::invalid_launch(message),
        },
        Ok(true) if arguments.len() == 1 && arguments[0] == "--explorer-companion" => loop {
            // The broker owns the companion's lifetime through its private job.
            std::thread::park();
        },
        Ok(true) if arguments.is_empty() => location::run(),
        _ => ExitCode::FAILURE,
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("The Mexasafe desktop requires the installed Windows service.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_unlock_does_not_accept_paths_or_authority() {
        assert_eq!(
            parse_startup(&["--explorer-unlock"]),
            Ok(Some(Startup::ExplorerUnlock))
        );
        assert!(parse_startup(&["--explorer-unlock", r"C:\untrusted.xlsx"]).is_err());
        assert_eq!(
            parse_startup(&["--explorer-setup"]),
            Ok(Some(Startup::ExplorerSetup {
                return_scope: false
            }))
        );
        assert_eq!(
            parse_startup(&["--explorer-setup", "--return-scope"]),
            Ok(Some(Startup::ExplorerSetup { return_scope: true }))
        );
        assert!(parse_startup(&["--explorer-setup", "--return-scope", "untrusted-path"]).is_err());
        assert_eq!(
            parse_startup(&["--explorer-imported-folders"]),
            Ok(Some(Startup::ExplorerImportedFolders {
                return_scope: false,
            }))
        );
        assert_eq!(
            parse_startup(&["--explorer-imported-folders", "--return-scope"]),
            Ok(Some(Startup::ExplorerImportedFolders {
                return_scope: true
            }))
        );
        assert!(parse_startup(&["--explorer-imported-folders", "C:\\source"]).is_err());
        let vault = "01010101010101010101010101010101";
        let collection = "02020202020202020202020202020202";
        assert_eq!(
            parse_startup(&["--explorer-app-requirements", vault, collection]),
            Ok(Some(Startup::ExplorerAppRequirements(
                VaultId([1; 16]),
                [2; 16]
            )))
        );
        assert_eq!(
            parse_startup(&["--explorer-app-review-status", vault, collection]),
            Ok(Some(Startup::ExplorerAppReviewStatus(
                VaultId([1; 16]),
                [2; 16]
            )))
        );
        assert_eq!(
            parse_startup(&["--explorer-add-files", vault, collection]),
            Ok(Some(Startup::ExplorerAddFiles(
                VaultId([1; 16]),
                ResourceId([2; 16])
            )))
        );
        assert_eq!(
            parse_startup(&["--explorer-version-history", vault, collection]),
            Ok(Some(Startup::ExplorerVersionHistory(
                VaultId([1; 16]),
                ResourceId([2; 16])
            )))
        );
        assert!(parse_startup(&["--explorer-version-history", vault, r"C:\source"]).is_err());
        assert!(parse_startup(&["--explorer-add-files", vault, r"C:\source"]).is_err());
        assert!(parse_startup(&["--explorer-app-requirements", vault, r"C:\source"]).is_err());
        assert!(
            parse_startup(&["--explorer-app-requirements", vault, collection, "extra"]).is_err()
        );
        assert!(parse_startup(&["--explorer-setup", r"C:\untrusted.xlsx"]).is_err());
        assert!(parse_startup(&["--explorer-setup", "01010101010101010101010101010101"]).is_err());
    }

    #[test]
    fn explorer_migrated_folder_shortcut_accepts_a_collection_and_optional_anchor() {
        let vault = "01010101010101010101010101010101";
        let collection = "02020202020202020202020202020202";
        let resource = "03030303030303030303030303030303";
        let command = "--explorer-migrated-folder-open";
        for (args, anchor) in [
            (vec![command, vault, collection], None),
            (
                vec![command, vault, collection, "--anchor", resource],
                Some(ResourceId([3; 16])),
            ),
        ] {
            assert_eq!(
                parse_startup(&args),
                Ok(Some(Startup::Folder(FolderLaunch {
                    vault: VaultId([1; 16]),
                    profile: None,
                    scope: FolderLaunchScope::Migrated {
                        collection: [2; 16],
                        anchor,
                    },
                    presentation: FolderPresentation::OpenInExplorer,
                })))
            );
        }
        assert!(parse_startup(&[command, vault, r"C:\Protected"]).is_err());
        assert!(parse_startup(&[command, vault, collection, "--edit"]).is_err());
    }

    #[test]
    fn mexasafe_folder_shortcut_binds_only_the_selected_vault() {
        let vault = "01010101010101010101010101010101";
        assert_eq!(
            parse_startup(&["--mexasafe-folder", vault]),
            Ok(Some(Startup::VaultFolder(VaultId([1; 16]))))
        );
        assert!(parse_startup(&["--mexasafe-folder", vault, "--edit"]).is_err());
        assert!(parse_startup(&["--mexasafe-folder", "00000000000000000000000000000000"]).is_err());
    }

    #[test]
    fn file_shortcut_accepts_only_its_two_nonzero_identifiers() {
        let vault = "01010101010101010101010101010101";
        let file = "02020202020202020202020202020202";
        assert_eq!(
            parse_startup(&["--protected-file", vault, file]),
            Ok(Some(Startup::File(VaultId([1; 16]), ResourceId([2; 16]))))
        );
        assert!(parse_startup(&["--protected-file", vault, file, "--edit"]).is_err());
        assert!(
            parse_startup(&[
                "--protected-file",
                vault,
                "00000000000000000000000000000000"
            ])
            .is_err()
        );
        assert!(parse_startup(&["--protected-file", vault]).is_err());
        assert!(parse_startup(&["--protected-file", vault, r"D:\private\file"]).is_err());
    }

    #[test]
    fn folder_shortcut_accepts_only_an_explicit_identifier_batch() {
        let vault = "01010101010101010101010101010101";
        let file = "02020202020202020202020202020202";
        let other = "03030303030303030303030303030303";
        let profile = "04040404040404040404040404040404";
        assert_eq!(parse_launch::<&str>(&[]), Ok(None));
        assert_eq!(
            parse_launch(&["--folder-open", vault, "--profile", profile, other, file]),
            Ok(Some(FolderLaunch {
                vault: VaultId([1; 16]),
                profile: Some(ProfileId([4; 16])),
                scope: FolderLaunchScope::Resources(vec![[2; 16], [3; 16]]),
                presentation: FolderPresentation::Desktop,
            }))
        );
        assert!(parse_launch(&["--folder-open", vault, file, file]).is_err());
        assert!(parse_launch(&["--folder-open", vault, file, r"C:\Other\file"]).is_err());
        assert!(parse_launch(&["--folder-open", vault, "--profile", profile]).is_err());
        assert_eq!(
            parse_launch(&["--migrated-folder-open", vault, other]),
            Ok(Some(FolderLaunch {
                vault: VaultId([1; 16]),
                profile: None,
                scope: FolderLaunchScope::Migrated {
                    collection: [3; 16],
                    anchor: None
                },
                presentation: FolderPresentation::Desktop,
            }))
        );
        assert!(parse_launch(&["--migrated-folder-open", vault, other, file]).is_err());
        assert_eq!(
            parse_launch(&["--migrated-folder-open", vault, other, "--anchor", file]),
            Ok(Some(FolderLaunch {
                vault: VaultId([1; 16]),
                profile: None,
                scope: FolderLaunchScope::Migrated {
                    collection: [3; 16],
                    anchor: Some(ResourceId([2; 16]))
                },
                presentation: FolderPresentation::Desktop,
            }))
        );
        assert_eq!(
            parse_launch(&[
                "--migrated-folder-open",
                vault,
                "--profile",
                profile,
                other,
                "--anchor",
                file
            ]),
            Ok(Some(FolderLaunch {
                vault: VaultId([1; 16]),
                profile: Some(ProfileId([4; 16])),
                scope: FolderLaunchScope::Migrated {
                    collection: [3; 16],
                    anchor: Some(ResourceId([2; 16])),
                },
                presentation: FolderPresentation::Desktop,
            }))
        );
        assert!(
            parse_launch(&[
                "--migrated-folder-open",
                vault,
                other,
                "--anchor",
                r"C:\Nested"
            ])
            .is_err()
        );
        assert_eq!(
            parse_launch(&[
                "--migration-status",
                vault,
                "--profile",
                profile,
                other,
                "--anchor",
                file
            ]),
            Ok(Some(FolderLaunch {
                vault: VaultId([1; 16]),
                profile: Some(ProfileId([4; 16])),
                scope: FolderLaunchScope::Migrated {
                    collection: [3; 16],
                    anchor: Some(ResourceId([2; 16]))
                },
                presentation: FolderPresentation::MigrationReview,
            }))
        );
    }
}
