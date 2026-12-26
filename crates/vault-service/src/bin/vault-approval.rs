//! The interactive hardware approval executable launched by the service.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;
#[cfg(any(windows, test))]
use zeroize::Zeroizing;

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "approval/document_dialog.rs"]
mod document_dialog;
#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "approval/genuine.rs"]
mod genuine;

#[cfg(windows)]
fn main() -> ExitCode {
    if native::run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("Mexasafe approval requires a protected Windows service launch.");
    ExitCode::FAILURE
}

#[cfg(any(windows, test))]
fn scope_text(scope: vault_protocol::prompt::Scope<'_>) -> String {
    format!(
        "User: {}\nApplication: {}\nAccess: {}\nDestination: Protected app on this PC\nDocument: {}{}\n{}\nMaximum access: {}",
        scope.user_label,
        scope.application_label,
        document_access(scope.mode),
        scope.resource_label,
        workspace_name_line(scope.workspace_name),
        document_identifiers(scope),
        access_duration(scope.access_for_ms),
    )
}

#[cfg(any(windows, test))]
fn document_access(mode: vault_protocol::broker::Mode) -> &'static str {
    use vault_protocol::broker::Mode;
    match mode {
        Mode::View => "View only",
        Mode::Edit => "View and edit",
    }
}

#[cfg(any(windows, test))]
fn document_identifiers(scope: vault_protocol::prompt::Scope<'_>) -> String {
    format!(
        "Vault ID: {:032x}\nResource ID: {:032x}\nApplication profile ID: {:032x}",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.profile.0),
    )
}

#[cfg(any(windows, test))]
fn document_review(scope: vault_protocol::prompt::Scope<'_>) -> String {
    format!(
        "File\n{}{}\n\nApproved app\n{}\n\nUser\n{}\n\nAccess\n{} on this PC · Up to {}",
        scope.resource_label,
        workspace_name_line(scope.workspace_name),
        scope.application_label,
        scope.user_label,
        document_access(scope.mode),
        access_duration(scope.access_for_ms),
    )
}

#[cfg(any(windows, test))]
fn workspace_name_line(name: Option<&str>) -> String {
    name.map(|name| format!("\nApp workspace filename: {name}"))
        .unwrap_or_default()
}

#[cfg(any(windows, test))]
fn metadata_text(scope: vault_protocol::prompt::Scope<'_>) -> String {
    format!(
        "User: {}\nApplication: {}\nAccess: File metadata only\nIncludes: Name, relative folder location, size, and version\nDocument: {}\nVault ID: {:032x}\nResource ID: {:032x}\nApplication profile ID: {:032x}\nMaximum access: {}",
        scope.user_label,
        scope.application_label,
        scope.resource_label,
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.profile.0),
        access_duration(scope.access_for_ms),
    )
}

#[cfg(any(windows, test))]
const FOLDER_REVIEW_ROWS: usize = 4;

#[cfg(any(windows, test))]
fn folder_app_pages(offer: &vault_protocol::prompt::folder::Offer<'_>) -> usize {
    offer
        .application_label
        .lines()
        .count()
        .div_ceil(FOLDER_REVIEW_ROWS)
        .max(1)
}

#[cfg(any(windows, test))]
fn folder_text(offer: &vault_protocol::prompt::folder::Offer<'_>, page: usize) -> String {
    let access_period = if offer.access_for_ms == vault_protocol::prompt::folder::ACCESS_UNTIL_LOCK
    {
        "Until the key is removed, Mexasafe locks, or Windows locks, sleeps, or hibernates."
            .to_owned()
    } else {
        format!("Up to {}", access_duration(offer.access_for_ms))
    };
    let app_pages = folder_app_pages(offer);
    let app_start = page.min(app_pages - 1) * FOLDER_REVIEW_ROWS;
    let app_count = offer.application_label.lines().count();
    let app_end = (app_start + FOLDER_REVIEW_ROWS).min(app_count);
    let app_heading = if app_pages > 1 {
        format!("Approved apps · {}–{app_end} of {app_count}", app_start + 1)
    } else {
        "Approved apps".to_owned()
    };
    let app_rows = Zeroizing::new(
        offer
            .application_label
            .lines()
            .skip(app_start)
            .take(FOLDER_REVIEW_ROWS)
            .collect::<Vec<_>>()
            .join("\n"),
    );
    if offer.navigation_only {
        if offer.app_access {
            return format!(
                "User\n{}\n\n{app_heading}\n{}\n\nThis folder has no files. The listed apps can open and save eligible files in its protected folders.\n{access_period}\n\nFolder\n{}",
                offer.user_label,
                app_rows.as_str(),
                offer.files[0].name,
            );
        }
        return format!(
            "User\n{}\n\nApplication\n{}\n\nFolder navigation only · {access_period}\n\nFolder\n{}",
            offer.user_label, offer.application_label, offer.files[0].name,
        );
    }
    let start = page.saturating_sub(app_pages - 1) * FOLDER_REVIEW_ROWS;
    let end = (start + FOLDER_REVIEW_ROWS).min(offer.files.len());
    let mut text = String::with_capacity(
        192 + offer.user_label.len()
            + app_rows.len()
            + offer.files[start..end]
                .iter()
                .map(|file| file.name.len() + 1)
                .sum::<usize>(),
    );
    use std::fmt::Write;
    let (application_heading, access) = if offer.app_access {
        (
            app_heading.as_str(),
            // ADR 0766 stage 1: this approval also covers moving to other
            // folders of the same protected tree, so the prompt must say so.
            "Folder unlock. The listed apps may open these files and save where edit is allowed until the folder locks. Moving to other folders in this protected tree needs no further approval.",
        )
    } else {
        (
            "Application",
            "Folder metadata only. Names, relative folder, sizes, and versions.",
        )
    };
    let _ = write!(
        text,
        "User\n{}\n\n{application_heading}\n{}\n\n{access}\n{access_period}\n\n",
        offer.user_label,
        app_rows.as_str(),
    );
    if start + 1 == end {
        let _ = write!(text, "File {end} of {}", offer.files.len());
    } else {
        let _ = write!(text, "Files {}–{end} of {}", start + 1, offer.files.len());
    }
    for file in &offer.files[start..end] {
        text.push('\n');
        text.push_str(file.name);
    }
    text
}

#[cfg(any(windows, test))]
fn database_text(scope: vault_protocol::prompt::database::Scope<'_>) -> String {
    let operation = scope.access.label();
    format!(
        "User: {}\nConnector: {}\nAccess: {operation}\nDestination: Protected connector on this PC\nVault: {}\nDatabase: {}\nVault ID: {:032x}\nResource ID: {:032x}\nConnector profile ID: {:032x}\nMaximum access: {}",
        scope.user_label,
        scope.connector_label,
        scope.vault_label,
        scope.database_label,
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.profile.0),
        access_duration(scope.access_for_ms),
    )
}

#[cfg(any(windows, test))]
fn export_text(scope: vault_protocol::prompt::export::Scope<'_>) -> String {
    format!(
        "User: {}\nApplication: {}\nAccess: Export one copy\nDocument: {}\nDestination:\n{}\n{}\n\nThis copy will be outside vault protection.\nApproval expires in {}",
        scope.user_label,
        scope.application_label,
        scope.document_label,
        scope.destination_label,
        export_identifiers(scope),
        access_duration(scope.verify_for_ms),
    )
}

#[cfg(any(windows, test))]
fn export_identifiers(scope: vault_protocol::prompt::export::Scope<'_>) -> String {
    format!(
        "Vault ID: {:032x}\nResource ID: {:032x}\nVersion ID: {:032x}",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.version.0),
    )
}

/// The language chosen in the Mexasafe app. The setting changes only words, so
/// a missing or damaged file just means English.
#[cfg(windows)]
fn spanish() -> bool {
    std::env::var_os("LOCALAPPDATA")
        .and_then(|folder| {
            std::fs::read(std::path::Path::new(&folder).join(r"Mexasafe\desktop-options")).ok()
        })
        .is_some_and(|options| options.starts_with(&[1, 1]))
}

/// The heading and button for a protected-folder approval.
#[cfg(any(windows, test))]
fn folder_change_action(
    action: vault_protocol::prompt::document_change::Action,
    spanish: bool,
) -> Option<(&'static str, &'static str)> {
    use vault_protocol::prompt::document_change::{Action, ProtectedPolicyChange as Change};
    let (english, translated) = match action {
        Action::EditProtectedPolicy { change, .. } => match change {
            Change::AddFolder => (
                ("Add this folder?", "Add folder"),
                ("¿Agregar esta carpeta?", "Agregar carpeta"),
            ),
            Change::RemoveFolder => (
                ("Remove this unused folder?", "Remove folder"),
                ("¿Quitar esta carpeta sin usar?", "Quitar carpeta"),
            ),
            Change::AddProgram => (
                (
                    "Let this program open your protected files?",
                    "Allow program",
                ),
                (
                    "¿Permitir que este programa abra tus archivos protegidos?",
                    "Permitir programa",
                ),
            ),
            Change::RemoveProgram => (
                ("Stop allowing this program?", "Remove program"),
                ("¿Dejar de permitir este programa?", "Quitar programa"),
            ),
        },
        Action::StopProtectingFolder { .. } => (
            (
                "Stop protecting this folder?",
                "Return my files unprotected",
            ),
            (
                "¿Dejar de proteger esta carpeta?",
                "Devolver mis archivos sin protección",
            ),
        ),
        Action::ApproveProtectedPrograms { convert: true, .. } => (
            ("Protect this folder?", "Protect folder"),
            ("¿Proteger esta carpeta?", "Proteger carpeta"),
        ),
        Action::ApproveProtectedPrograms { convert: false, .. } => (
            ("Unlock this folder?", "Unlock"),
            ("¿Desbloquear esta carpeta?", "Desbloquear"),
        ),
        _ => return None,
    };
    Some(if spanish { translated } else { english })
}

/// What a protected-folder approval does, and the identifiers behind it.
#[cfg(any(windows, test))]
fn folder_change_text(
    scope: vault_protocol::prompt::document_change::Scope<'_>,
    spanish: bool,
) -> (String, String) {
    use vault_protocol::prompt::document_change::{Action, ProtectedPolicyChange as Change};
    let tr = |english: &'static str, translated: &'static str| {
        if spanish { translated } else { english }
    };
    let path = scope.application_label;
    let mut details = String::new();
    let text = match scope.action {
        Action::StopProtectingFolder { files, bytes, .. } => format!(
            "{path}\n{files} {}, {bytes} bytes\n\n{}",
            tr("files", "archivos"),
            tr(
                "Mexasafe puts readable files back in this folder. Ransomware and any other program can then change them. The encrypted history stays in Mexasafe.",
                "Mexasafe vuelve a dejar archivos legibles en esta carpeta. Un ransomware o cualquier otro programa podrá modificarlos. El historial cifrado se queda en Mexasafe.",
            ),
        ),
        Action::EditProtectedPolicy { change, .. } => {
            if matches!(change, Change::AddProgram | Change::RemoveProgram) {
                details = format!("{path}\nSigner SHA-256  {}\n\n", scope.document_label);
            }
            let summary = match change {
                Change::AddFolder => tr(
                    "This only adds the folder to the list. Its files are not protected until you choose Protect this folder.",
                    "Esto solo agrega la carpeta a la lista. Sus archivos no estarán protegidos hasta que elijas Proteger esta carpeta.",
                ),
                Change::RemoveFolder => tr(
                    "This takes the folder off the list. It does not delete files or history.",
                    "Esto quita la carpeta de la lista. No borra archivos ni historial.",
                ),
                Change::AddProgram => tr(
                    "It will be able to read, change and delete files while your folders are unlocked. Allow only a program that you installed and trust.",
                    "Podrá leer, cambiar y borrar archivos mientras tus carpetas estén desbloqueadas. Permite solo un programa que instalaste y en el que confías.",
                ),
                Change::RemoveProgram => tr(
                    "It will no longer be able to open files in your protected folders.",
                    "Ya no podrá abrir archivos de tus carpetas protegidas.",
                ),
            };
            format!("{path}\n\n{summary}")
        }
        Action::ApproveProtectedPrograms { convert, .. } => {
            let mut names = Vec::new();
            let mut entries = scope.document_label.split('\n');
            while let (Some(program), Some(signer)) = (entries.next(), entries.next()) {
                names.push(program.rsplit('\\').next().unwrap_or(program));
                details.push_str(&format!("{program}\nSigner SHA-256  {signer}\n\n"));
            }
            let conversion = if convert {
                tr(
                    "Mexasafe will encrypt and verify each file, then remove the readable originals. Afterward the files are here only while the folder is unlocked. This can take a while: keep the PC on and the key connected.\n\n",
                    "Mexasafe cifrará y verificará cada archivo y luego borrará los originales legibles. Después, los archivos solo estarán aquí mientras la carpeta esté desbloqueada. Puede tardar: no apagues el equipo ni desconectes la llave.\n\n",
                )
            } else {
                ""
            };
            format!(
                "{path}\n\n{conversion}{}\n{}\n\n{}",
                tr(
                    "Programs that can open and change its files:",
                    "Programas que pueden abrir y cambiar sus archivos:",
                ),
                names.join("\n"),
                tr(
                    "Anything that takes over one of these programs can too, so lock the folder when you finish.",
                    "Si algo toma el control de uno de estos programas, también podrá. Bloquea la carpeta al terminar.",
                ),
            )
        }
        _ => String::new(),
    };
    details.push_str(&format!(
        "User  {}\nVault ID  {:032x}\nFolder ID  {:032x}",
        scope.user_label,
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
    ));
    let expires = access_duration(scope.verify_for_ms);
    (
        format!(
            "{text}\n\n{} {expires}.",
            tr("This request expires in", "Esta solicitud vence en")
        ),
        details,
    )
}

#[cfg(any(windows, test))]
fn document_change_text(scope: vault_protocol::prompt::document_change::Scope<'_>) -> String {
    use vault_protocol::prompt::document_change::Action;
    let versions = match scope.action {
        Action::StopProtectingFolder { .. }
        | Action::EditProtectedPolicy { .. }
        | Action::ApproveProtectedPrograms { .. } => {
            let (text, details) = folder_change_text(scope, false);
            return format!("{text}\n\n{details}");
        }
        Action::CopyCollection {
            current, retained, ..
        } => {
            return format!(
                "Folder  {}\nUser  {}\n\nCopy checkpoint {retained} into a new protected subfolder named Recovered {retained}. Current revision  {current}. Existing files stay in place. Approval expires in {}.",
                scope.application_label,
                scope.user_label,
                access_duration(scope.verify_for_ms)
            );
        }
        Action::RestoreCollection {
            collection,
            current,
            retained,
        } => {
            return format!(
                "Folder  {}\nUser  {}\nVault ID  {:032x}\nCollection ID  {:032x}\n\nCurrent revision  {current}\nRestore from revision  {retained}\n\nThis restores the entire folder. Later revisions remain available in history. Approval expires in {}.",
                scope.application_label,
                scope.user_label,
                u128::from_be_bytes(scope.vault.0),
                u128::from_be_bytes(collection),
                access_duration(scope.verify_for_ms),
            );
        }
        Action::RestoreProtectedFile {
            current, retained, ..
        } => {
            return format!(
                "File  {}\nUser  {}\n\nCurrent folder revision  {current}\nRestore this file from revision  {retained}\n\nThe restored file will be saved in a new revision. Approval expires in {}.",
                scope.application_label,
                scope.user_label,
                access_duration(scope.verify_for_ms),
            );
        }
        Action::ApproveCollectionSave {
            collection,
            base_sequence,
            summary,
        } => {
            return format!(
                "Collection workspace  {}\nUser  {}\nApplication  {}\nCollection ID  {:032x}\nSaved revision  {base_sequence}\n\nFiles rewritten  {}\nFiles renamed  {}\nFiles removed  {}\nFile signatures changed  {}\nNew encryption-like content  {}\n\nVerify to allow this held save once. Approval expires in {}.",
                scope.document_label,
                scope.user_label,
                scope.application_label,
                u128::from_be_bytes(collection),
                summary.rewritten,
                summary.renamed,
                summary.removed,
                summary.signature_changes,
                summary.newly_encrypted,
                access_duration(scope.verify_for_ms),
            );
        }
        Action::ChangeRetention {
            collection,
            previous_minimum,
            proposed_minimum,
        } => {
            let rule = |minimum: Option<std::num::NonZeroU64>| {
                minimum.map_or_else(
                    || "Keep all retained history".to_owned(),
                    |minimum| format!("Keep at least {minimum} collection revisions"),
                )
            };
            return format!(
                "User  {}
Vault ID  {:032x}
Collection ID  {:032x}

Current rule  {}
Proposed rule  {}

This changes the collection policy. Approval expires in {}.",
                scope.user_label,
                u128::from_be_bytes(scope.vault.0),
                u128::from_be_bytes(collection),
                rule(previous_minimum),
                rule(proposed_minimum),
                access_duration(scope.verify_for_ms),
            );
        }
        Action::PurgeHistory {
            collection,
            oldest,
            current,
            retain_from,
            minimum,
        } => {
            return format!(
                "User  {}
Vault ID  {:032x}
Collection ID  {:032x}

Purge collection revisions {oldest} through {}.
Keep collection revisions {retain_from} through {current}.
The retention rule requires at least {minimum} revisions.

This permanently removes these revisions from vault history. Approval expires in {}.",
                scope.user_label,
                u128::from_be_bytes(scope.vault.0),
                u128::from_be_bytes(collection),
                retain_from.saturating_sub(1),
                access_duration(scope.verify_for_ms),
            );
        }
        Action::Restore { retained, current } => format!(
            "Retained version  {:032x}\nCurrent version  {:032x}\n\nThis creates a new version and keeps the current version in history.",
            u128::from_be_bytes(retained.0),
            u128::from_be_bytes(current.0),
        ),
        Action::Delete { current } => {
            return format!(
                "{}\n\nThis removes the current file. Protected history is retained.\n\nUser  {}\nApplication  {}\nCurrent version  {:032x}\nVault ID  {:032x}\nResource ID  {:032x}\nApproval expires in {}",
                scope.document_label,
                scope.user_label,
                scope.application_label,
                u128::from_be_bytes(current.0),
                u128::from_be_bytes(scope.vault.0),
                u128::from_be_bytes(scope.resource.0),
                access_duration(scope.verify_for_ms),
            );
        }
        Action::RestoreDeleted { retained, removed } => format!(
            "Retained version  {:032x}\nLast removed version  {:032x}\n\nThis restores the file as a new current version.",
            u128::from_be_bytes(retained.0),
            u128::from_be_bytes(removed.0),
        ),
    };
    format!(
        "User  {}\nApplication  {}\nDocument  {}\n\n{versions}\nVault ID  {:032x}\nResource ID  {:032x}\nApproval expires in {}",
        scope.user_label,
        scope.application_label,
        scope.document_label,
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        access_duration(scope.verify_for_ms),
    )
}

#[cfg(any(windows, test))]
fn handoff_text(scope: vault_protocol::prompt::handoff::Scope<'_>) -> String {
    use vault_protocol::broker::Mode;
    let document = scope.document;
    let operation = match document.mode {
        Mode::View => "View only",
        Mode::Edit => "View and save changes to this vault file",
    };
    format!(
        "User: {}\nFrom: {}\nTo: {} (protected app on this PC)\nAccess: {operation}\nDocument: {}{}\nVault ID: {:032x}\nResource ID: {:032x}\nVersion ID: {:032x}\nSource profile ID: {:032x}\nRecipient profile ID: {:032x}\nMaximum access: {}\nAccess ends when the source session ends.",
        document.user_label,
        scope.source_label,
        document.application_label,
        document.resource_label,
        workspace_name_line(document.workspace_name),
        u128::from_be_bytes(document.vault.0),
        u128::from_be_bytes(document.resource.0),
        u128::from_be_bytes(scope.version.0),
        u128::from_be_bytes(scope.source_profile.0),
        u128::from_be_bytes(document.profile.0),
        access_duration(document.access_for_ms),
    )
}

#[cfg(any(windows, test))]
fn access_duration(milliseconds: u32) -> String {
    let seconds = milliseconds / 1_000;
    let fraction = milliseconds % 1_000;
    let mut duration = if seconds >= 60 {
        format!("{} min ", seconds / 60)
    } else {
        String::new()
    };
    use std::fmt::Write as _;
    write!(duration, "{}", seconds % 60).expect("writing to a String cannot fail");
    if fraction != 0 {
        write!(duration, ".{fraction:03}").expect("writing to a String cannot fail");
    }
    duration.push_str(" sec");
    duration
}
#[cfg(any(windows, test))]
fn enrollment_text(offer: vault_protocol::prompt::enrollment::Creation<'_>) -> String {
    use vault_protocol::prompt::enrollment::Purpose;
    let action = match offer.purpose {
        Purpose::Initial => "Windows identity verified",
        Purpose::Replacement => "Replace a lost security key",
        Purpose::SharedInitial { host_label } => {
            return format!(
                "Host identity verified\nHost: {host_label}\nRecipient: {}\nVault: {}\n\nUse your own external security key.",
                offer.user_label, offer.vault_label
            );
        }
    };
    format!(
        "{action}\nUser: {}\nVault: {}",
        offer.user_label, offer.vault_label
    )
}

#[cfg(any(windows, test))]
fn replacement_review_text(offer: vault_protocol::prompt::enrollment::Creation<'_>) -> String {
    format!(
        "Recovery package verified\nAffected account: {}\nVault: {}\n\nThe lost key is locked. This grants key replacement only.",
        offer.user_label, offer.vault_label
    )
}

#[cfg(any(windows, test))]
fn import_text(scope: vault_protocol::prompt::import::Scope<'_>) -> String {
    format!(
        "User: {}\nVault: {}\nDocument: {}\nSize: {} bytes\n\nOffline recovery package verified for this vault.",
        scope.user_label, scope.vault_label, scope.document_label, scope.length
    )
}

#[cfg(any(windows, test))]
fn sqlite_setup_text(scope: vault_protocol::prompt::import::Scope<'_>) -> String {
    format!(
        "User: {}\nVault: {}\nDatabase: {}\nResource ID: {:032x}\nInitialize an empty SQLite database.",
        scope.user_label,
        scope.vault_label,
        scope.document_label,
        u128::from_be_bytes(scope.resource.0),
    )
}

#[cfg(any(windows, test))]
fn postgres_setup_text(scope: vault_protocol::prompt::import::Scope<'_>) -> String {
    format!(
        "User: {}\nVault: {}\nPostgreSQL database: {}\nResource ID: {:032x}\nInitialize the collection encryption key.",
        scope.user_label,
        scope.vault_label,
        scope.document_label,
        u128::from_be_bytes(scope.resource.0),
    )
}

#[cfg(any(windows, test))]
fn migration_text(scope: vault_protocol::prompt::migration::Scope<'_>) -> String {
    use std::fmt::Write as _;

    let mut text = format!(
        "User: {}\nVault: {}\nFolder: {}\nEntries: {}\nSize: {} bytes\nInventory fingerprint: ",
        scope.user_label, scope.vault_label, scope.folder_label, scope.entries, scope.bytes
    );
    for byte in scope.inventory {
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    text.push_str("\n\nThe offline recovery package was unlocked for this request. Original files remain outside vault protection.");
    text
}

#[cfg(any(windows, test))]
fn share_text(scope: vault_protocol::prompt::share::Scope<'_>) -> String {
    use vault_protocol::{broker::Mode, prompt::share::Role};

    let other = match scope.role {
        Role::Owner | Role::Remove | Role::RemoveHosted | Role::ReinstateHosted => "Recipient",
        Role::Recipient => "Owner",
    };
    let mode = match scope.mode {
        Mode::View => "View",
        Mode::Edit => "View and edit",
    };
    if scope.role == Role::Recipient {
        return format!(
            "Protected file: {}\nVault: {}\nInvited by: {}\nWindows user: {}\nAccess: {mode}\n\nUse your enrolled security key to accept this invitation.",
            scope.resource_label, scope.vault_label, scope.other_label, scope.actor_label,
        );
    }
    let access = if matches!(scope.role, Role::Remove | Role::RemoveHosted) {
        "Current access"
    } else {
        "Access"
    };
    format!(
        "User: {}\n{other}: {}\nVault: {}\nFile: {}\n{access}: {mode}",
        scope.actor_label, scope.other_label, scope.vault_label, scope.resource_label
    )
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::{
        cell::{Cell, RefCell},
        mem::size_of,
        num::NonZeroUsize,
        ptr::null_mut,
        time::{Duration, Instant},
    };

    use vault_core::policy::PrincipalId;
    use vault_protocol::{
        SessionId,
        broker::Mode,
        prompt::{
            Offer, Reply,
            enrollment::{Capture, Creation, Purpose},
            folder, import, migration, share,
        },
        windows::{EnrollmentClient, PromptClient, PromptExchange, receive_prompt},
    };
    use vault_service::auth::{
        AssertionRequest, prompt as adapter,
        prompt_cancel::RemoteCancellation,
        registration,
        windows::{
            Error as KeyError, request_relayed_usb_assertion, request_relayed_usb_registration,
        },
    };
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, NTE_USER_CANCELLED, S_FALSE, S_OK, WPARAM},
        System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoInitializeSecurity, CoUninitialize,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
        },
        UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_ERROR_ICON,
                TDCBF_CANCEL_BUTTON, TDE_CONTENT, TDE_FOOTER, TDE_MAIN_INSTRUCTION,
                TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_SHOW_PROGRESS_BAR,
                TDM_CLICK_BUTTON, TDM_ENABLE_BUTTON, TDM_SET_ELEMENT_TEXT,
                TDM_SET_MARQUEE_PROGRESS_BAR, TDM_SET_PROGRESS_BAR_MARQUEE, TDN_BUTTON_CLICKED,
                TDN_CREATED, TDN_TIMER, TaskDialogIndirect,
            },
            WindowsAndMessaging::{HWND_NOTOPMOST, HWND_TOPMOST, IDCANCEL, SendMessageW},
        },
    };
    use windows_sys::core::HRESULT;

    use super::genuine::{self, View};
    use zeroize::Zeroizing;

    const CONNECT_WAIT: Duration = Duration::from_secs(5);
    const CONTINUE: i32 = 100;
    const PREVIOUS_FILES: i32 = 101;
    const NEXT_FILES: i32 = 102;
    const CHANGE_APPLICATION: i32 = 103;
    const IN_VIEW: &str = "Approve only a change that you started.";

    pub fn run() -> Result<(), ()> {
        let _com = ApprovalCom::initialize()?;
        receive_prompt(Instant::now() + CONNECT_WAIT, |exchange| match exchange {
            PromptExchange::Approval(client, offer) => present_document(client, offer, false, None),
            PromptExchange::Database(client, offer) => present_database(client, offer),
            PromptExchange::Enrollment(client, offer) => present_enrollment(client, offer),
            PromptExchange::Export(client, offer) => present_export(client, offer),
            PromptExchange::DocumentChange(client, offer) => present_document_change(client, offer),
            PromptExchange::Folder(client, offer) => present_folder(client, offer),
            PromptExchange::Handoff(client, offer) => present_handoff(client, offer),
            PromptExchange::HistoryPreview(client, offer) => present_history_preview(client, offer),
            PromptExchange::VersionedOpen(client, offer) => {
                present_document(client, offer.document, false, Some(offer.version))
            }
            PromptExchange::Checkpoint(client, offer) => {
                let request = adapter::request_from_offer(&offer).map_err(|_| ())?;
                present_assertion_with_action(
                    client,
                    offer.binding.session,
                    offer.scope.verify_for_ms,
                    &request,
                    ("Mexasafe approval", "Resume protected checkpoint", "Verify and resume"),
                    super::scope_text(offer.scope),
                    (None, false),
                )
            }
            PromptExchange::SharedView(client, offer) => present_shared_view(client, offer),
            PromptExchange::Metadata(client, offer) => present_metadata(client, offer),
            PromptExchange::Renewal(client, offer) => present_document(client, offer, true, None),
            PromptExchange::Import(client, offer) => present_import(
                client,
                offer,
                "Import this first document into the protected vault?",
                super::import_text(offer.scope),
            ),
            PromptExchange::SqliteSetup(client, offer) => present_import(
                client,
                offer,
                "Initialize this protected SQLite database?",
                super::sqlite_setup_text(offer.scope),
            ),
            PromptExchange::FileCopy(client, offer) => {
                let request = AssertionRequest::new(offer.rp_id, offer.credential, offer.binding.challenge, offer.prf_input).map_err(|_| ())?;
                let scope = offer.scope;
                present_assertion_with_action(client, offer.binding.session, scope.verify_for_ms, &request,
                    ("Mexasafe · Add to local vault", "Import this file copy?", "Verify and import copy"),
                    format!("{}\n{} bytes\n\nDestination reference  {}\nUser  {}\n\nThe source file stays outside vault protection.",
                        scope.document_label, scope.length, scope.vault_label, scope.user_label), (None, true),
                )
            }
            PromptExchange::CreateFile(client, offer) => {
                let request = AssertionRequest::new(offer.rp_id, offer.credential, offer.binding.challenge, offer.prf_input).map_err(|_| ())?;
                let scope = offer.scope;
                present_assertion_with_action(client, offer.binding.session, scope.verify_for_ms, &request,
                    ("Mexasafe · Add to local vault", "Create this protected file?", "Verify and create"),
                    format!("{}\n\nDestination reference  {}\nUser  {}\n\nThe vault will create an empty file.",
                        scope.document_label, scope.vault_label, scope.user_label), (None, true),
                )
            }
            PromptExchange::CreateFolder(client, offer) => {
                let scope = offer.scope;
                present_import(
                    client,
                    offer,
                    "Create the protected Mexasafe folder?",
                    format!(
                        "Vault  {}\nUser  {}\n\nThe new protected folder starts empty.",
                        scope.vault_label, scope.user_label
                    ),
                )
            }
            PromptExchange::SqlServerSetup(client, offer) => present_import(
                client,
                offer,
                "Initialize the key for this protected SQL Server database?",
                format!("Database: {}\nVault: {}\nUser: {}", offer.scope.document_label, offer.scope.vault_label, offer.scope.user_label),
            ),
            PromptExchange::PostgresSetup(client, offer) => present_import(
                client,
                offer,
                "Initialize the key for this protected PostgreSQL database?",
                super::postgres_setup_text(offer.scope),
            ),
            PromptExchange::Migration(client, offer) => present_migration(client, offer, false),
            PromptExchange::FolderCopy(client, offer) => present_migration(client, offer, true),
            PromptExchange::Share(client, offer) => present_share(client, offer),
            PromptExchange::SharedBrowse(client, offer) => {
                let request = AssertionRequest::new(
                    offer.rp_id,
                    offer.credential,
                    offer.binding.challenge,
                    offer.prf_input,
                )
                .map_err(|_| ())?;
                let scope = format!(
                    "User  {}\nHost  {}\nVault  {:032x}",
                    offer.user_label,
                    offer.host_label,
                    u128::from_be_bytes(offer.vault.0)
                );
                present_assertion(
                    client,
                    offer.binding.session,
                    offer.verify_for_ms,
                    &request,
                    "Mexasafe shared vault",
                    "Find the files shared with you?",
                    scope,
                )
            }
        })
        .map_err(|_| ())?
    }

    struct ApprovalCom;

    impl ApprovalCom {
        fn initialize() -> Result<Self, ()> {
            use std::ptr::null;
            // SAFETY: This is the dedicated helper's UI thread, before any COM calls.
            if unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) } < 0 {
                return Err(());
            }
            let apartment = Self;
            // SAFETY: Default COM service descriptors and no caller-provided pointers.
            // Windows Security needs to authenticate and impersonate the interactive caller.
            if unsafe {
                CoInitializeSecurity(
                    null_mut(),
                    -1,
                    null(),
                    null(),
                    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                    RPC_C_IMP_LEVEL_IMPERSONATE,
                    null(),
                    0,
                    null(),
                )
            } < 0
            {
                return Err(());
            }
            Ok(apartment)
        }
    }

    impl Drop for ApprovalCom {
        fn drop(&mut self) {
            // SAFETY: initialize established the COM apartment on this thread.
            unsafe { CoUninitialize() };
        }
    }

    fn present_database(
        client: PromptClient,
        offer: vault_protocol::prompt::database::Offer<'_>,
    ) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        present_assertion(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            "Mexasafe database approval",
            "Allow this connector to access the protected database?",
            super::database_text(offer.scope),
        )
    }

    fn present_metadata(client: PromptClient, offer: Offer<'_>) -> Result<(), ()> {
        let request = adapter::request_from_offer(&offer).map_err(|_| ())?;
        present_assertion(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            "Mexasafe file metadata approval",
            "Allow this application to see the specified file metadata?",
            super::metadata_text(offer.scope),
        )
    }

    fn present_folder(client: PromptClient, offer: folder::Offer<'_>) -> Result<(), ()> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.verify_for_ms));
        let cancellation =
            RemoteCancellation::from_launch_workspace(offer.binding.session).map_err(|_| ())?;
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        let text = Zeroizing::new(super::folder_text(&offer, 0));
        let dialog = Dialog {
            approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
            deadline,
            capture: &|owner, remaining| {
                request_relayed_usb_assertion(owner, &request, remaining, &cancellation).ok()
            },
            capturing: Cell::new(false),
            result: Cell::new(None),
            renewal: false,
            enrollment: false,
            document_details: None,
            identifiers: None,
            folder: Some(FolderReview {
                offer: &offer,
                page: Cell::new(0),
            }),
            view: (!offer.app_access).then(View::new),
        };
        let (capture, action) = dialog.run_with_button(
            "Mexasafe folder approval",
            if offer.app_access {
                "Unlock folder for approved apps"
            } else {
                "Review protected folder access"
            },
            &text,
            if offer.app_access {
                "Unlock with hardware key"
            } else {
                "Continue with hardware key"
            },
        )?;
        let reply = match capture.as_ref() {
            Some(capture) => adapter::capture_reply(capture),
            None if action == IDCANCEL => Reply::Declined,
            None => return Err(()),
        };
        client.reply(reply, deadline).map_err(|_| ())
    }

    fn present_export(
        client: PromptClient,
        offer: vault_protocol::prompt::export::Offer<'_>,
    ) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.scope.verify_for_ms));
        let cancellation =
            RemoteCancellation::from_launch_workspace(offer.binding.session).map_err(|_| ())?;
        let dialog = Dialog {
            approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
            deadline,
            capture: &|owner, remaining| {
                request_relayed_usb_assertion(owner, &request, remaining, &cancellation).ok()
            },
            capturing: Cell::new(false),
            result: Cell::new(None),
            renewal: false,
            enrollment: false,
            document_details: None,
            identifiers: None,
            folder: None,
            view: Some(View::new()),
        };
        let capture = dialog.run_review(
            |ended, verify| super::document_dialog::show_export(offer.scope, ended, verify),
            || {
                let text = Zeroizing::new(super::export_text(offer.scope));
                dialog.run(
                    "Mexasafe · File export",
                    "Approve export",
                    &text,
                    "Verify and export",
                )
            },
        )?;
        let reply = capture
            .as_ref()
            .map_or(Reply::Declined, adapter::capture_reply);
        client.reply(reply, deadline).map_err(|_| ())
    }

    fn present_handoff(
        client: PromptClient,
        offer: vault_protocol::prompt::handoff::Offer<'_>,
    ) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        let (heading, action) = match offer.scope.document.mode {
            vault_protocol::broker::Mode::View => {
                ("Approve a read-only handoff?", "Verify and allow viewing")
            }
            vault_protocol::broker::Mode::Edit => (
                "Approve viewing and saving changes in the vault?",
                "Verify and allow editing",
            ),
        };
        present_assertion_with_action(
            client,
            offer.binding.session,
            offer.scope.document.verify_for_ms,
            &request,
            ("Mexasafe application handoff", heading, action),
            super::handoff_text(offer.scope),
            (None, true),
        )
    }

    fn present_shared_view(
        client: PromptClient,
        offer: vault_protocol::prompt::SharedViewOffer<'_>,
    ) -> Result<(), ()> {
        use vault_protocol::prompt::SharedViewStage;

        let (heading, action, context) = match offer.stage {
            SharedViewStage::Local => (
                "Approve the protected app on this PC?",
                "Verify local app",
                "Configured main PC",
            ),
            SharedViewStage::Host => (
                "Approve this access from the verified main PC?",
                "Verify for main PC",
                "Verified main PC",
            ),
        };
        let document = offer.document;
        let request = adapter::request_from_offer(&document).map_err(|_| ())?;
        let review = format!(
            "{context}: {}\n\n{}",
            offer.host_label,
            super::scope_text(document.scope)
        );
        present_assertion_with_action(
            client,
            document.binding.session,
            document.scope.verify_for_ms,
            &request,
            ("Mexasafe · Shared file", heading, action),
            review,
            (None, true),
        )
    }

    fn present_history_preview(
        client: PromptClient,
        offer: vault_protocol::prompt::HistoryPreviewOffer<'_>,
    ) -> Result<(), ()> {
        let document = offer.document;
        let scope = document.scope;
        let request = AssertionRequest::new(
            document.rp_id,
            document.credential,
            document.binding.challenge,
            document.prf_input,
        )
        .map_err(|_| ())?;
        let review = format!(
            "User  {}\nFile  {}{}\nApp  {}\nAccess  Read only\nVersion  {:032x}\n\nSession duration  {}",
            scope.user_label,
            scope.resource_label,
            super::workspace_name_line(scope.workspace_name),
            scope.application_label,
            u128::from_be_bytes(offer.retained.0),
            super::access_duration(scope.access_for_ms),
        );
        present_assertion(
            client,
            document.binding.session,
            scope.verify_for_ms,
            &request,
            "Mexasafe version history",
            "Preview this saved version?",
            review,
        )
    }

    fn present_document_change(
        client: PromptClient,
        offer: vault_protocol::prompt::document_change::Offer<'_>,
    ) -> Result<(), ()> {
        use vault_protocol::prompt::document_change::Action;
        let spanish = super::spanish();
        let action = match offer.scope.action {
            Action::Restore { .. } => (
                "Mexasafe version restore",
                "Restore this earlier version?",
                "Verify and restore",
            ),
            Action::Delete { .. } => (
                "Mexasafe file deletion",
                "Delete from vault?",
                "Verify and delete",
            ),
            Action::RestoreDeleted { .. } => (
                "Mexasafe deleted file recovery",
                "Restore deleted file?",
                "Verify and restore",
            ),
            Action::ChangeRetention { .. } => (
                "Mexasafe history and retention",
                "Change collection retention?",
                "Verify and change retention",
            ),
            Action::PurgeHistory { .. } => (
                "Mexasafe history and retention",
                "Purge these earlier collection revisions?",
                "Verify and purge",
            ),
            Action::ApproveCollectionSave { .. } => (
                "Mexasafe collection save",
                "Approve these protected collection changes?",
                "Verify and save",
            ),
            Action::CopyCollection { .. } => (
                "Mexasafe protected folder history",
                "Recover as a separate protected copy?",
                "Verify and copy",
            ),
            Action::RestoreCollection { .. } => (
                "Mexasafe collection history",
                "Restore the entire protected collection?",
                "Verify and restore collection",
            ),
            Action::RestoreProtectedFile { .. } => (
                "Mexasafe protected folder history",
                "Restore this protected file?",
                "Verify and restore file",
            ),
            Action::EditProtectedPolicy { .. }
            | Action::StopProtectingFolder { .. }
            | Action::ApproveProtectedPrograms { .. } => {
                let (heading, button) =
                    super::folder_change_action(offer.scope.action, spanish).ok_or(())?;
                ("Mexasafe", heading, button)
            }
        };
        let (text, details) = if super::folder_change_action(offer.scope.action, spanish).is_some()
        {
            let (text, details) = super::folder_change_text(offer.scope, spanish);
            (text, Some(details))
        } else {
            (super::document_change_text(offer.scope), None)
        };
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        present_assertion_with_action(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            action,
            text,
            // Allowing the usual programs is part of each unlock.
            (
                details,
                !matches!(
                    offer.scope.action,
                    Action::ApproveProtectedPrograms { convert: false, .. }
                ),
            ),
        )
    }

    fn present_import(
        client: PromptClient,
        offer: import::Offer<'_>,
        heading: &str,
        text: String,
    ) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        present_assertion(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            "Mexasafe collection setup",
            heading,
            text,
        )
    }

    fn present_migration(
        client: PromptClient,
        offer: migration::Offer<'_>,
        copy: bool,
    ) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        present_assertion_with_action(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            if copy {
                (
                    "Mexasafe · Add to local vault",
                    "Import this folder copy?",
                    "Verify and import",
                )
            } else {
                (
                    "Mexasafe · Folder migration",
                    "Approve folder migration",
                    "Verify and import",
                )
            },
            if copy {
                let scope = offer.scope;
                format!(
                    "Folder: {}\nDestination: {}\nEntries: {}\nSize: {} bytes\n\nOriginal files remain outside vault protection.",
                    scope.folder_label, scope.vault_label, scope.entries, scope.bytes
                )
            } else {
                super::migration_text(offer.scope)
            },
            (None, true),
        )
    }

    fn present_share(client: PromptClient, offer: share::Offer<'_>) -> Result<(), ()> {
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(|_| ())?;
        if offer.scope.role == share::Role::Recipient {
            let deadline =
                Instant::now() + Duration::from_millis(u64::from(offer.scope.verify_for_ms));
            let cancellation =
                RemoteCancellation::from_launch_workspace(offer.binding.session).map_err(|_| ())?;
            let dialog = Dialog {
                approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
                deadline,
                capture: &|owner, remaining| {
                    request_relayed_usb_assertion(owner, &request, remaining, &cancellation).ok()
                },
                capturing: Cell::new(false),
                result: Cell::new(None),
                renewal: false,
                enrollment: false,
                document_details: None,
                identifiers: None,
                folder: None,
                view: Some(View::new()),
            };
            let capture = dialog.run_review(
                |ended, verify| {
                    super::document_dialog::show_share_recipient(offer.scope, ended, verify)
                },
                || {
                    let text = Zeroizing::new(super::share_text(offer.scope));
                    dialog.run(
                        "Mexasafe · Accept vault access",
                        "Accept vault access",
                        &text,
                        "Verify and accept",
                    )
                },
            )?;
            return client
                .reply(
                    capture
                        .as_ref()
                        .map_or(Reply::Declined, adapter::capture_reply),
                    deadline,
                )
                .map_err(|_| ());
        }
        let heading = match offer.scope.role {
            share::Role::Owner => "Share this protected file?",
            share::Role::Recipient => "Accept access to this protected file?",
            share::Role::Remove => "Remove this recipient’s access to the protected file?",
            share::Role::RemoveHosted => {
                "Revoke this recipient’s hosted access to the protected file?"
            }
            share::Role::ReinstateHosted => {
                "Restore this recipient’s eligibility to view the hosted file?"
            }
        };
        present_assertion(
            client,
            offer.binding.session,
            offer.scope.verify_for_ms,
            &request,
            "Mexasafe sharing approval",
            heading,
            super::share_text(offer.scope),
        )
    }

    fn present_assertion(
        client: PromptClient,
        session: SessionId,
        verify_for_ms: u32,
        request: &AssertionRequest,
        title: &str,
        heading: &str,
        text: String,
    ) -> Result<(), ()> {
        present_assertion_with_action(
            client,
            session,
            verify_for_ms,
            request,
            (title, heading, "Continue with hardware key"),
            text,
            (None, true),
        )
    }

    fn present_assertion_with_action(
        client: PromptClient,
        session: SessionId,
        verify_for_ms: u32,
        request: &AssertionRequest,
        (title, heading, button): (&str, &str, &str),
        text: String,
        (identifiers, protects): (Option<String>, bool),
    ) -> Result<(), ()> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let cancellation = RemoteCancellation::from_launch_workspace(session).map_err(|_| ())?;
        let text = Zeroizing::new(text);
        let capture = capture_dialog(
            &cancellation,
            deadline,
            (title, heading),
            (&text, identifiers.as_deref()),
            button,
            protects,
            |owner, remaining| {
                request_relayed_usb_assertion(owner, request, remaining, &cancellation).ok()
            },
        )?;
        client
            .reply(
                capture
                    .as_ref()
                    .map_or(Reply::Declined, adapter::capture_reply),
                deadline,
            )
            .map_err(|_| ())
    }

    fn present_document(
        client: PromptClient,
        offer: Offer<'_>,
        renewal: bool,
        version: Option<vault_protocol::VersionId>,
    ) -> Result<(), ()> {
        use super::document_dialog::Purpose;

        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.scope.verify_for_ms));
        let cancellation =
            RemoteCancellation::from_launch_workspace(offer.binding.session).map_err(|_| ())?;
        let request = adapter::request_from_offer(&offer).map_err(|_| ())?;
        let details = Zeroizing::new(super::document_identifiers(offer.scope));
        let mut text = Zeroizing::new(if renewal {
            super::scope_text(offer.scope)
        } else {
            super::document_review(offer.scope)
        });
        if let Some(version) = version {
            use std::fmt::Write as _;
            let _ = write!(
                text,
                "\n\nSelected version  {:032x}",
                u128::from_be_bytes(version.0)
            );
        }
        if renewal {
            text.insert_str(0, "Your session is still active. Use your security key to keep this file open.\nThe session locks if verification fails, is canceled, or times out.\n\n");
        }
        let heading = match (renewal, offer.scope.mode) {
            (false, Mode::View) => "Start read-only session",
            (false, Mode::Edit) => "Start editing session",
            (true, Mode::View) => "Verify to continue viewing",
            (true, Mode::Edit) => "Verify to continue editing",
        };
        let dialog = Dialog {
            approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
            deadline,
            capture: &|owner, remaining| {
                request_relayed_usb_assertion(owner, &request, remaining, &cancellation).ok()
            },
            capturing: Cell::new(false),
            result: Cell::new(None),
            renewal,
            enrollment: false,
            document_details: (!renewal).then_some(details.as_str()),
            identifiers: None,
            folder: None,
            view: None,
        };
        let title = if renewal {
            "Mexasafe"
        } else {
            "Mexasafe · Confirm access"
        };
        let button = match (renewal, offer.scope.mode) {
            (true, _) => "Verify and continue",
            (false, Mode::View) => "Verify and open",
            (false, Mode::Edit) => "Verify and edit",
        };
        let change_app = Cell::new(false);
        let capture = dialog.run_review(
            |ended, verify| {
                super::document_dialog::show(
                    offer.scope,
                    version,
                    if renewal {
                        Purpose::Renew
                    } else {
                        Purpose::Open
                    },
                    heading,
                    button,
                    ended,
                    verify,
                )
                .map(|requested| change_app.set(requested))
            },
            || {
                let (capture, action) = dialog.run_with_button(title, heading, &text, button)?;
                change_app.set(!renewal && action == CHANGE_APPLICATION);
                Ok(capture)
            },
        )?;
        let reply = if change_app.get() {
            Reply::ChangeApplication
        } else {
            capture
                .as_ref()
                .map_or(Reply::Declined, adapter::capture_reply)
        };
        client.reply(reply, deadline).map_err(|_| ())
    }

    fn present_enrollment(client: EnrollmentClient, offer: Creation<'_>) -> Result<(), ()> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.verify_for_ms));
        let cancellation =
            RemoteCancellation::from_launch_workspace(offer.binding.session).map_err(|_| ())?;
        let request = registration::Request::new(
            offer.rp_id,
            PrincipalId(offer.principal),
            offer.user_label,
            offer.binding.challenge,
        )
        .map_err(|_| ())?;
        let (heading, action) = match offer.purpose {
            Purpose::Initial => ("Enroll your security key".into(), "Verify and enroll"),
            Purpose::Replacement => (
                "Replace lost security key".into(),
                "Verify new key and replace",
            ),
            Purpose::SharedInitial { .. } => (
                format!("Join {}", offer.vault_label),
                "Verify and enroll key",
            ),
        };
        let text = Zeroizing::new(if offer.purpose == Purpose::Initial {
            format!(
                "{}\n\nConnect an external security key.",
                super::enrollment_text(offer)
            )
        } else {
            super::enrollment_text(offer)
        });
        let proceed = offer.purpose != Purpose::Replacement
            || capture_dialog(
                &cancellation,
                deadline,
                ("Mexasafe · Lost-key recovery", "Authorize key replacement"),
                (&Zeroizing::new(super::replacement_review_text(offer)), None),
                "Continue to replacement",
                true,
                |_, _| Some(()),
            )?
            .is_some();
        let creation = if proceed {
            capture_enrollment(
                &cancellation,
                deadline,
                &heading,
                &text,
                action,
                |owner, remaining| {
                    request_relayed_usb_registration(owner, &request, remaining, &cancellation)
                },
            )?
        } else {
            None
        };
        let capture = creation.as_ref().map(|capture| Capture {
            credential: &capture.credential_id,
            authenticator_data: &capture.authenticator_data,
            attestation_object: &capture.attestation_object,
        });
        client
            .exchange_creation(capture, deadline, |client, offer| {
                let deadline = deadline
                    .min(Instant::now() + Duration::from_millis(u64::from(offer.verify_for_ms)));
                let request = AssertionRequest::new(
                    offer.rp_id,
                    offer.credential,
                    offer.binding.challenge,
                    offer.prf_input,
                )
                .map_err(|_| ())?;
                let capture = capture_enrollment(
                    &cancellation,
                    deadline,
                    "Verify with your security key",
                    &text,
                    "Verify and continue",
                    |owner, remaining| {
                        request_relayed_usb_assertion(owner, &request, remaining, &cancellation)
                    },
                )?;
                let reply = capture
                    .as_ref()
                    .map_or(Reply::Declined, adapter::capture_reply);
                client.reply(reply, deadline).map_err(|_| ())
            })
            .map_err(|_| ())?
            .unwrap_or(Ok(()))
    }

    fn capture_enrollment<T>(
        cancellation: &RemoteCancellation,
        deadline: Instant,
        heading: &str,
        text: &str,
        action: &str,
        capture: impl Fn(NonZeroUsize, Duration) -> Result<T, KeyError>,
    ) -> Result<Option<T>, ()> {
        const TITLE: &str = "Mexasafe hardware enrollment";
        let dialog = Dialog {
            approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
            deadline,
            capture: &|owner, remaining| Some(capture(owner, remaining)),
            capturing: Cell::new(false),
            result: Cell::new(None),
            renewal: false,
            enrollment: true,
            document_details: None,
            identifiers: None,
            folder: None,
            view: Some(View::new()),
        };
        let result = dialog.run(TITLE, heading, text, action)?;
        let diagnostic;
        let (heading, message) = match result {
            Some(Ok(capture)) => return Ok(Some(capture)),
            Some(Err(KeyError::MissingPrf)) => (
                "This key cannot unlock the vault",
                "Required key-release support is unavailable. The vault remains locked. Start enrollment again with a supported external key.",
            ),
            Some(Err(KeyError::UnsupportedApi(_))) => (
                "Windows security-key support is unavailable",
                "This version of Windows cannot complete the required security-key operation. The vault remains locked.",
            ),
            None | Some(Err(KeyError::ApprovalEnded | KeyError::Native(NTE_USER_CANCELLED))) => {
                return Ok(None);
            }
            Some(Err(KeyError::Native(code))) if code as u32 == 0x8007_04c7 => return Ok(None),
            Some(Err(KeyError::Native(code))) => {
                diagnostic = format!(
                    "Windows Security could not verify the key. The vault remains locked.\n\nWindows error 0x{:08X}",
                    code as u32
                );
                (
                    "Security key verification could not finish",
                    diagnostic.as_str(),
                )
            }
            Some(Err(_)) => (
                "Security key verification could not finish",
                "Mexasafe could not complete the key check. The vault remains locked.",
            ),
        };
        dialog.run(TITLE, heading, message, "")?;
        Ok(None)
    }

    fn capture_dialog<T>(
        cancellation: &RemoteCancellation,
        deadline: Instant,
        (title, heading): (&str, &str),
        (text, identifiers): (&str, Option<&str>),
        button: &str,
        protects: bool,
        capture: impl Fn(NonZeroUsize, Duration) -> Option<T>,
    ) -> Result<Option<T>, ()> {
        let dialog = Dialog {
            approval_ended: &|| cancellation.approval_ended(Duration::ZERO),
            deadline,
            capture: &capture,
            capturing: Cell::new(false),
            result: Cell::new(None),
            renewal: false,
            enrollment: false,
            document_details: None,
            identifiers,
            folder: None,
            view: protects.then(View::new),
        };
        dialog.run(title, heading, text, button)
    }

    thread_local! {
        /// The label of the button that approves in the dialog being shown.
        static APPROVE: RefCell<String> = const { RefCell::new(String::new()) };
    }

    struct Dialog<'a, T> {
        approval_ended: &'a dyn Fn() -> bool,
        deadline: Instant,
        capture: &'a dyn Fn(NonZeroUsize, Duration) -> Option<T>,
        capturing: Cell<bool>,
        result: Cell<Option<T>>,
        renewal: bool,
        enrollment: bool,
        document_details: Option<&'a str>,
        /// Shown only when the person expands the details.
        identifiers: Option<&'a str>,
        folder: Option<FolderReview<'a>>,
        /// Set except for a routine unlock or document session.
        view: Option<View>,
    }

    struct FolderReview<'a> {
        offer: &'a folder::Offer<'a>,
        page: Cell<usize>,
    }

    impl FolderReview<'_> {
        fn has_next(&self) -> bool {
            let file_pages = self.offer.files.len().div_ceil(super::FOLDER_REVIEW_ROWS);
            self.page.get() + 1 < super::folder_app_pages(self.offer) + file_pages - 1
        }

        fn can_approve(&self) -> bool {
            self.page.get() + 1 >= super::folder_app_pages(self.offer)
        }

        fn update_buttons(&self, window: HWND) {
            // SAFETY: The caller invokes this only on the live task dialog thread.
            unsafe {
                SendMessageW(
                    window,
                    TDM_ENABLE_BUTTON as u32,
                    PREVIOUS_FILES as usize,
                    isize::from(self.page.get() > 0),
                );
                SendMessageW(
                    window,
                    TDM_ENABLE_BUTTON as u32,
                    NEXT_FILES as usize,
                    isize::from(self.has_next()),
                );
                SendMessageW(
                    window,
                    TDM_ENABLE_BUTTON as u32,
                    CONTINUE as usize,
                    isize::from(self.can_approve()),
                );
            }
        }

        fn navigate(&self, window: HWND, button: i32) {
            let page = match button {
                PREVIOUS_FILES if self.page.get() > 0 => self.page.get() - 1,
                NEXT_FILES if self.has_next() => self.page.get() + 1,
                _ => return,
            };
            let text = Zeroizing::new(super::folder_text(self.offer, page));
            let contents = Zeroizing::new(wide(&text));
            // SAFETY: The task dialog copies the terminated text during this message.
            let status = unsafe {
                SendMessageW(
                    window,
                    TDM_SET_ELEMENT_TEXT as u32,
                    TDE_CONTENT as usize,
                    contents.as_ptr() as isize,
                )
            };
            if status == S_OK as isize {
                self.page.set(page);
                self.update_buttons(window);
            }
        }
    }

    impl<T> Dialog<'_, T> {
        fn run_review(
            &self,
            review: impl FnOnce(&dyn Fn() -> bool, &dyn Fn(NonZeroUsize)) -> Result<(), ()>,
            fallback: impl FnOnce() -> Result<Option<T>, ()>,
        ) -> Result<Option<T>, ()> {
            if self.ended() {
                return Err(());
            }
            let started = Cell::new(false);
            let shown = review(&|| self.ended(), &|owner| {
                started.set(true);
                self.collect_assertion(owner);
            });
            if self.ended() {
                return Err(());
            }
            if shown.is_ok() || started.get() {
                Ok(self.result.take())
            } else {
                fallback()
            }
        }

        fn run(
            &self,
            title: &str,
            heading: &str,
            text: &str,
            button: &str,
        ) -> Result<Option<T>, ()> {
            self.run_with_button(title, heading, text, button)
                .map(|(result, _)| result)
        }

        fn run_with_button(
            &self,
            title: &str,
            heading: &str,
            text: &str,
            button: &str,
        ) -> Result<(Option<T>, i32), ()> {
            if self.ended() {
                return Err(());
            }
            APPROVE.set(button.to_owned());
            let action = self.show(title, heading, text, button)?;
            if self.ended() {
                return Err(());
            }
            Ok((self.result.take(), action))
        }

        fn ended(&self) -> bool {
            Instant::now() >= self.deadline || (self.approval_ended)()
        }

        fn collect_assertion(&self, owner: NonZeroUsize) {
            if !self.ended() {
                self.result.set((self.capture)(
                    owner,
                    self.deadline.saturating_duration_since(Instant::now()),
                ));
            }
        }

        fn show(&self, title: &str, heading: &str, text: &str, button: &str) -> Result<i32, ()> {
            let title = wide(title);
            let heading = wide(heading);
            let content = Zeroizing::new(wide(text));
            let details = self
                .document_details
                .map(|value| Zeroizing::new(wide(value)));
            let identifiers = self.identifiers.map(|value| Zeroizing::new(wide(value)));
            let hardware_enrollment = self.enrollment && !button.is_empty();
            let enrollment_details = hardware_enrollment.then(|| wide("Use an external FIDO2 key with user verification and key-release support on this PC. The vault also checks the key model against its enrollment policy."));
            let supported = wide("Supported keys");
            let hide_supported = wide("Hide supported-key requirements");
            let (reveal, hide) = match (self.identifiers.is_some(), super::spanish()) {
                (false, _) => ("Show request IDs", "Hide request IDs"),
                (true, false) => ("Show details", "Hide details"),
                (true, true) => ("Mostrar detalles", "Ocultar detalles"),
            };
            let (reveal, hide) = (wide(reveal), wide(hide));
            let key_notice = wide("Keep your security key connected while using the app.");
            let in_view = wide(IN_VIEW);
            let label = wide(button);
            let verify = wide("Verify and continue");
            let lock = wide("Lock now");
            let previous = wide("Previous page");
            let next = wide("Next page");
            let change = wide("Change application");
            let buttons = [
                TASKDIALOG_BUTTON {
                    nButtonID: CONTINUE,
                    pszButtonText: label.as_ptr(),
                },
                TASKDIALOG_BUTTON {
                    nButtonID: PREVIOUS_FILES,
                    pszButtonText: previous.as_ptr(),
                },
                TASKDIALOG_BUTTON {
                    nButtonID: NEXT_FILES,
                    pszButtonText: next.as_ptr(),
                },
            ];
            let renewal_buttons = [
                TASKDIALOG_BUTTON {
                    nButtonID: IDCANCEL,
                    pszButtonText: lock.as_ptr(),
                },
                TASKDIALOG_BUTTON {
                    nButtonID: CONTINUE,
                    pszButtonText: verify.as_ptr(),
                },
            ];
            let document_buttons = [
                buttons[0],
                TASKDIALOG_BUTTON {
                    nButtonID: CHANGE_APPLICATION,
                    pszButtonText: change.as_ptr(),
                },
            ];
            let (buttons, common_buttons) = if self.renewal {
                (&renewal_buttons[..], 0)
            } else if button.is_empty() {
                (&buttons[..0], TDCBF_CANCEL_BUTTON)
            } else if self.folder.as_ref().is_some_and(FolderReview::has_next) {
                (&buttons[..], TDCBF_CANCEL_BUTTON)
            } else if details.is_some() {
                (&document_buttons[..], TDCBF_CANCEL_BUTTON)
            } else {
                (&buttons[..1], TDCBF_CANCEL_BUTTON)
            };
            let configuration = TASKDIALOGCONFIG {
                cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
                dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
                    | TDF_CALLBACK_TIMER
                    | if hardware_enrollment {
                        TDF_SHOW_PROGRESS_BAR
                    } else {
                        0
                    },
                dwCommonButtons: common_buttons,
                pszWindowTitle: title.as_ptr(),
                Anonymous1: TASKDIALOGCONFIG_0 {
                    pszMainIcon: if self.enrollment && button.is_empty() {
                        TD_ERROR_ICON
                    } else {
                        std::ptr::null()
                    },
                },
                pszMainInstruction: heading.as_ptr(),
                pszContent: content.as_ptr(),
                pszExpandedInformation: details
                    .as_ref()
                    .or(identifiers.as_ref())
                    .map(|value| value.as_ptr())
                    .or_else(|| enrollment_details.as_ref().map(|value| value.as_ptr()))
                    .unwrap_or(std::ptr::null()),
                pszExpandedControlText: if hardware_enrollment {
                    hide_supported.as_ptr()
                } else {
                    hide.as_ptr()
                },
                pszCollapsedControlText: if hardware_enrollment {
                    supported.as_ptr()
                } else {
                    reveal.as_ptr()
                },
                pszFooter: if details.is_some() {
                    key_notice.as_ptr()
                } else if self.view.is_some() && !button.is_empty() {
                    in_view.as_ptr()
                } else {
                    std::ptr::null()
                },
                cButtons: buttons.len() as u32,
                pButtons: buttons.as_ptr(),
                nDefaultButton: IDCANCEL,
                cxWidth: 420,
                pfCallback: Some(dialog_event::<T>),
                lpCallbackData: std::ptr::from_ref(self).addr() as isize,
                ..Default::default()
            };
            // SAFETY: the dialog is modal. The configuration, callback state,
            // UTF-16 buffers and button array outlive the native call.
            let mut action = 0;
            let status =
                unsafe { TaskDialogIndirect(&configuration, &mut action, null_mut(), null_mut()) };
            (status >= 0).then_some(action).ok_or(())
        }
    }

    unsafe extern "system" fn dialog_event<T>(
        window: HWND,
        notification: u32,
        key: WPARAM,
        _message: LPARAM,
        data: isize,
    ) -> HRESULT {
        // SAFETY: show passes a live Dialog address through lpCallbackData.
        // Windows invokes this callback on the dialog's thread.
        let state = unsafe { &*(data as *const Dialog<'_, T>) };
        if state.capturing.get() {
            // A nested message during the native credential UI must neither
            // start another operation nor tear down its owner window.
            return if notification == TDN_BUTTON_CLICKED as u32 {
                S_FALSE
            } else {
                S_OK
            };
        }
        if notification == TDN_CREATED as u32 {
            APPROVE.with_borrow(|label| genuine::watch(window, label));
        }
        if let Some(view) = &state.view {
            if notification == TDN_CREATED as u32 {
                // Only another always-on-top window can then cover this one.
                genuine::place(window, HWND_TOPMOST);
                enable_continue(window, false);
            } else if notification == TDN_TIMER as u32 {
                let notice = view.check(window).unwrap_or_else(|| IN_VIEW.to_owned());
                if view.changed(&notice) {
                    set_footer(window, &notice);
                }
                enable_continue(window, view.clear(window));
            }
        }
        if notification == TDN_TIMER as u32 && state.ended() {
            // SAFETY: the callback's HWND refers to its live task dialog.
            unsafe { SendMessageW(window, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0) };
        }
        if let Some(folder) = &state.folder {
            if notification == TDN_CREATED as u32 && folder.has_next() {
                folder.update_buttons(window);
            }
            if notification == TDN_BUTTON_CLICKED as u32
                && matches!(key as i32, PREVIOUS_FILES | NEXT_FILES)
            {
                if !state.ended() {
                    folder.navigate(window, key as i32);
                }
                return S_FALSE;
            }
            if notification == TDN_BUTTON_CLICKED as u32
                && key == CONTINUE as usize
                && !folder.can_approve()
            {
                return S_FALSE;
            }
        }
        if notification == TDN_BUTTON_CLICKED as u32
            && key == CONTINUE as usize
            && !state.ended()
            && let Some(owner) = NonZeroUsize::new(window.addr())
        {
            if state.view.as_ref().is_some_and(|view| !view.clear(window))
                || !genuine::pressed(window)
            {
                return S_FALSE;
            }
            if state.view.is_some() {
                // The Windows Security prompt must be able to appear in front.
                genuine::place(window, HWND_NOTOPMOST);
            }
            state.capturing.set(true);
            if state.enrollment {
                let heading = wide("Verify with your security key");
                let waiting = wide("Waiting for verification. Follow the Windows Security prompt.");
                // SAFETY: the dialog copies the text during this synchronous call.
                unsafe {
                    SendMessageW(
                        window,
                        TDM_SET_ELEMENT_TEXT as u32,
                        TDE_MAIN_INSTRUCTION as usize,
                        heading.as_ptr() as isize,
                    );
                    SendMessageW(
                        window,
                        TDM_SET_ELEMENT_TEXT as u32,
                        TDE_CONTENT as usize,
                        waiting.as_ptr() as isize,
                    );
                    SendMessageW(window, TDM_SET_MARQUEE_PROGRESS_BAR as u32, 1, 0);
                    SendMessageW(window, TDM_SET_PROGRESS_BAR_MARQUEE as u32, 1, 0);
                    SendMessageW(window, TDM_ENABLE_BUTTON as u32, CONTINUE as usize, 0);
                    SendMessageW(window, TDM_ENABLE_BUTTON as u32, IDCANCEL as usize, 0);
                }
            }
            state.collect_assertion(owner);
            state.capturing.set(false);
        }
        S_OK
    }

    fn enable_continue(window: HWND, enabled: bool) {
        // SAFETY: called only on the live task dialog's thread.
        unsafe {
            SendMessageW(
                window,
                TDM_ENABLE_BUTTON as u32,
                CONTINUE as usize,
                isize::from(enabled),
            )
        };
    }

    fn set_footer(window: HWND, text: &str) {
        let text = wide(text);
        // SAFETY: the dialog copies the terminated text during this message.
        unsafe {
            SendMessageW(
                window,
                TDM_SET_ELEMENT_TEXT as u32,
                TDE_FOOTER as usize,
                text.as_ptr() as isize,
            )
        };
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows_sys::{
            Win32::UI::WindowsAndMessaging::{MB_OK, MessageBoxW},
            core::w,
        };

        #[test]
        #[ignore = "interactive Windows hardware approval fixture"]
        fn enrollment_pages_fixture() {
            let dialog = Dialog {
                approval_ended: &|| false,
                deadline: Instant::now() + Duration::from_secs(120),
                capture: &|owner, _| {
                    // SAFETY: The modal hardware review owns this live HWND.
                    unsafe {
                        MessageBoxW(
                            owner.get() as HWND,
                            w!("Synthetic hardware prompt. No security key is used."),
                            w!("Enrollment fixture"),
                            MB_OK,
                        );
                    }
                    Some(())
                },
                capturing: Cell::new(false),
                result: Cell::new(None),
                renewal: false,
                enrollment: true,
                document_details: None,
                identifiers: None,
                folder: None,
                view: None,
            };
            assert_eq!(dialog.run("Mexasafe hardware enrollment", "Enroll your security key", "Windows identity verified\nUser: Test owner\nVault: Local vault\n\nConnect an external security key.", "Verify and enroll"), Ok(Some(())));
            assert_eq!(
                dialog.run(
                    "Mexasafe hardware enrollment",
                    "This key cannot unlock the vault",
                    "Required key-release support is unavailable. The vault remains locked.",
                    ""
                ),
                Ok(None)
            );
        }

        /// Run on a disposable desktop: other threads try to answer and cover
        /// the dialog. With MEXASAFE_REAL_CLICK set, a person then approves it.
        #[test]
        #[ignore = "interactive; takes over the desktop"]
        fn other_programs_cannot_approve_or_cover() {
            use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
            use windows_sys::Win32::{
                Foundation::RECT,
                UI::WindowsAndMessaging::{
                    CreateWindowExW, DestroyWindow, DispatchMessageW, GetWindowRect, MSG,
                    PM_REMOVE, PeekMessageW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
                },
            };
            genuine::tests::restrict();
            let captured = AtomicBool::new(false);
            let real = std::env::var_os("MEXASAFE_REAL_CLICK").is_some();
            let dialog = Dialog {
                approval_ended: &|| false,
                deadline: Instant::now() + Duration::from_secs(if real { 60 } else { 16 }),
                capture: &|_, _| {
                    captured.store(true, SeqCst);
                    Some(())
                },
                capturing: Cell::new(false),
                result: Cell::new(None),
                renewal: false,
                enrollment: false,
                document_details: None,
                identifiers: None,
                folder: None,
                view: Some(View::new()),
            };
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_secs(3));
                    let window = genuine::tests::dialog();
                    // SAFETY: a plain window that this thread creates and destroys.
                    unsafe {
                        let mut bounds = RECT::default();
                        GetWindowRect(window, &mut bounds);
                        let class = wide("Static");
                        let cover = CreateWindowExW(
                            WS_EX_TOPMOST,
                            class.as_ptr(),
                            class.as_ptr(),
                            WS_POPUP | WS_VISIBLE,
                            bounds.left,
                            bounds.top,
                            200,
                            200,
                            null_mut(),
                            null_mut(),
                            null_mut(),
                            std::ptr::null(),
                        );
                        assert!(!cover.is_null());
                        let mut message = MSG::default();
                        for _ in 0..20 {
                            while PeekMessageW(&mut message, null_mut(), 0, 0, PM_REMOVE) != 0 {
                                DispatchMessageW(&message);
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        assert!(genuine::covering_any(window).is_some());
                        DestroyWindow(cover);
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    assert!(genuine::covering_any(window).is_none());
                    genuine::tests::attack(
                        "Approve program",
                        (TDM_CLICK_BUTTON as u32, CONTINUE as usize),
                        &captured,
                    );
                });
                let result = dialog.run(
                    "Approval fixture",
                    "Add this allowed program?",
                    "Synthetic program",
                    "Approve program",
                );
                genuine::tests::log(format!("result {result:?}"));
                assert_eq!(captured.load(SeqCst), real);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::{ProfileId, ResourceId, VaultId, broker::Mode, prompt::Scope};

    #[test]
    fn folder_review_shows_exact_names_and_access_on_each_page() {
        use vault_protocol::{
            RequestId, SessionId,
            prompt::{Binding, folder},
        };
        let offer = folder::Offer {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            vault: VaultId([4; 16]),
            profile: ProfileId([5; 16]),
            user_label: "Jamie",
            application_label: "Protected folder",
            navigation_only: false,
            app_access: false,
            files: ["first", "second", "third", "fourth", "fifth"]
                .into_iter()
                .enumerate()
                .map(|(index, name)| folder::File {
                    resource: ResourceId([index as u8 + 1; 16]),
                    name,
                })
                .collect(),
            verify_for_ms: 500,
            access_for_ms: 60_000,
            rp_id: "vault.example.invalid",
            credential: &[6; 32],
            prf_input: [7; 32],
        };
        assert!(folder_text(&offer, 0).ends_with("Files 1–4 of 5\nfirst\nsecond\nthird\nfourth"));
        let end = folder_text(&offer, 1);
        assert!(end.contains("Jamie\n\nApplication\nProtected folder"));
        assert!(end.contains("Folder metadata only"));
        assert!(end.contains("Up to 1 min"));
        assert!(end.ends_with("File 5 of 5\nfifth"));
        let mut navigation = offer;
        navigation.app_access = true;
        let labels = [
            "Word",
            "Excel",
            "Acrobat",
            "QuickBooks",
            "CrossLink",
            "Notepad++",
        ]
        .map(|app| format!("{app} Protected Document Workspace Integration (view and edit)"))
        .join("\n");
        assert!(labels.len() > 255);
        navigation.application_label = &labels;
        let first_apps = folder_text(&navigation, 0);
        assert!(first_apps.contains("Approved apps · 1–4 of 6"));
        assert!(
            first_apps
                .contains("QuickBooks Protected Document Workspace Integration (view and edit)")
        );
        assert!(!first_apps.contains("CrossLink"));
        let remaining_apps = folder_text(&navigation, 1);
        assert!(remaining_apps.contains("Approved apps · 5–6 of 6"));
        assert!(
            remaining_apps
                .contains("CrossLink Protected Document Workspace Integration (view and edit)")
        );
        assert!(remaining_apps.ends_with("Files 1–4 of 5\nfirst\nsecond\nthird\nfourth"));
        assert!(folder_text(&navigation, 2).ends_with("File 5 of 5\nfifth"));
        navigation.files.truncate(1);
        navigation.navigation_only = true;
        assert!(folder_text(&navigation, 1).contains("Approved apps · 5–6 of 6"));
        navigation.application_label = "Word and Excel";
        navigation.access_for_ms = folder::ACCESS_UNTIL_LOCK;
        let text = folder_text(&navigation, 0);
        assert!(text.contains("Approved apps\nWord and Excel"));
        assert!(text.contains("This folder has no files"));
        assert!(text.contains(
            "Until the key is removed, Mexasafe locks, or Windows locks, sleeps, or hibernates."
        ));
        assert!(text.ends_with("Folder\nfirst"));
    }

    #[test]
    fn metadata_prompt_names_the_app_resource_and_disclosed_fields() {
        let text = metadata_text(Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::View,
            user_label: "Owner",
            application_label: "Protected browser",
            resource_label: "report",
            workspace_name: None,
            verify_for_ms: 1_000,
            access_for_ms: 2_500,
        });
        assert!(text.contains("Application: Protected browser\nAccess: File metadata only"));
        assert!(text.contains(
            "Includes: Name, relative folder location, size, and version\nDocument: report"
        ));
        assert!(text.contains("Resource ID: 02020202020202020202020202020202"));
        assert!(text.ends_with("Maximum access: 2.500 sec"));
    }

    #[test]
    fn handoff_prompt_identifies_the_apps_version_and_recipient_access() {
        let text = handoff_text(vault_protocol::prompt::handoff::Scope {
            document: Scope {
                vault: VaultId([1; 16]),
                resource: ResourceId([2; 16]),
                profile: ProfileId([3; 16]),
                mode: Mode::Edit,
                user_label: "Owner",
                application_label: "Review tool",
                resource_label: "report",
                workspace_name: Some("Review input"),
                verify_for_ms: 1_500,
                access_for_ms: 3_000,
            },
            source_profile: ProfileId([4; 16]),
            source_label: "Source editor",
            version: vault_protocol::VersionId([5; 16]),
        });
        assert!(text.contains("From: Source editor\nTo: Review tool (protected app on this PC)"));
        assert!(
            text.contains("Access: View and save changes to this vault file\nDocument: report")
        );
        assert!(text.contains("Access ends when the source session ends."));
        assert!(text.contains("App workspace filename: Review input"));
        assert!(text.contains("Version ID: 05050505050505050505050505050505"));
        assert!(text.contains("Source profile ID: 04040404040404040404040404040404"));
        assert!(text.contains("Recipient profile ID: 03030303030303030303030303030303"));
        assert!(text.contains("Maximum access: 3 sec\n"));
    }

    #[test]
    fn export_prompt_shows_the_exact_destination_and_version() {
        let text = export_text(vault_protocol::prompt::export::Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            version: vault_protocol::VersionId([3; 16]),
            profile: ProfileId([4; 16]),
            destination: [5; 16],
            user_label: "Owner",
            application_label: "Mexasafe",
            document_label: "report",
            destination_label: r"C:\Synthetic Workspace\report",
            verify_for_ms: 1500,
        });
        assert!(text.contains("Access: Export one copy"));
        assert!(text.contains("Destination:\nC:\\Synthetic Workspace\\report\n"));
        assert!(text.contains("Version ID: 03030303030303030303030303030303"));
        assert!(text.ends_with("Approval expires in 1.500 sec"));
    }

    #[test]
    fn database_prompt_reviews_write_only_and_the_connector_destination() {
        use vault_protocol::{database::Access, prompt::database::Scope};
        let text = database_text(Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            access: Access::Write,
            user_label: "Owner",
            vault_label: "Vault",
            connector_label: "Report connector",
            database_label: "Quarterly report",
            verify_for_ms: 1_000,
            access_for_ms: 3_000,
        });
        assert_eq!(
            text,
            "User: Owner\nConnector: Report connector\nAccess: Write records\nDestination: Protected connector on this PC\nVault: Vault\nDatabase: Quarterly report\nVault ID: 01010101010101010101010101010101\nResource ID: 02020202020202020202020202020202\nConnector profile ID: 03030303030303030303030303030303\nMaximum access: 3 sec"
        );
    }

    #[test]
    fn document_change_prompts_explain_each_operation_and_its_versions() {
        use vault_protocol::{
            VersionId,
            prompt::document_change::{Action, CollectionChangeSummary, Scope},
        };
        let retained = VersionId([4; 16]);
        let current = VersionId([5; 16]);
        let scope = Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            action: Action::Restore { retained, current },
            user_label: "Owner",
            application_label: "Mexasafe",
            document_label: "Quarterly report",
            verify_for_ms: 1000,
        };
        let text = document_change_text(scope);
        assert!(text.contains("Document  Quarterly report\n"));
        assert!(text.contains("Retained version  04040404040404040404040404040404\nCurrent version  05050505050505050505050505050505"));
        assert!(text.contains("creates a new version and keeps the current version in history"));
        let deletion = document_change_text(Scope {
            action: Action::Delete { current },
            ..scope
        });
        assert!(deletion.starts_with("Quarterly report\n\n"));
        assert!(deletion.contains("Current version  05050505050505050505050505050505"));
        assert!(deletion.contains("This removes the current file. Protected history is retained."));
        let recovery = document_change_text(Scope {
            action: Action::RestoreDeleted {
                retained,
                removed: current,
            },
            ..scope
        });
        assert!(recovery.contains("Retained version  04040404040404040404040404040404\nLast removed version  05050505050505050505050505050505"));
        assert!(recovery.contains("This restores the file as a new current version."));
        let bulk = document_change_text(Scope {
            action: Action::ApproveCollectionSave {
                collection: [6; 16],
                base_sequence: 12,
                summary: CollectionChangeSummary {
                    rewritten: 5,
                    renamed: 2,
                    removed: 1,
                    signature_changes: 2,
                    newly_encrypted: 1,
                },
            },
            ..scope
        });
        assert!(bulk.contains("Saved revision  12"));
        assert!(bulk.contains("Files rewritten  5\nFiles renamed  2\nFiles removed  1\nFile signatures changed  2\nNew encryption-like content  1"));
        assert!(bulk.contains("Verify to allow this held save once."));
        let rollback = document_change_text(Scope {
            action: Action::RestoreCollection {
                collection: [6; 16],
                current: 12,
                retained: 8,
            },
            ..scope
        });
        assert!(rollback.contains("Current revision  12\nRestore from revision  8"));
        assert!(rollback.contains("Later revisions remain available in history."));
        let signer = "37".repeat(32);
        let review = format!("C:\\Windows\\explorer.exe\n{signer}");
        let programs = document_change_text(Scope {
            action: Action::ApproveProtectedPrograms {
                digest: [7; 32],
                convert: true,
            },
            application_label: r"C:\Documents\Accounting",
            document_label: &review,
            ..scope
        });
        assert!(programs.contains(&format!(
            "C:\\Windows\\explorer.exe\nSigner SHA-256  {signer}"
        )));
        assert!(programs.contains("then remove the readable originals"));
        // The words come first; identifiers wait behind the details button.
        for spanish in [false, true] {
            for convert in [false, true] {
                let action = Action::ApproveProtectedPrograms {
                    digest: [7; 32],
                    convert,
                };
                let (text, details) = folder_change_text(
                    Scope {
                        action,
                        application_label: r"C:\Documents\Accounting",
                        document_label: &review,
                        ..scope
                    },
                    spanish,
                );
                assert!(text.starts_with("C:\\Documents\\Accounting\n"));
                assert!(text.contains("\nexplorer.exe\n"));
                assert!(!text.contains(&signer) && !text.contains("01010101"));
                assert!(details.contains(&signer) && details.contains("01010101"));
                assert_eq!(text.contains("borrará los originales"), spanish && convert);
                assert!(folder_change_action(action, spanish).is_some());
            }
        }
    }

    #[test]
    fn sharing_prompts_name_the_other_party_and_show_the_access_mode() {
        use vault_protocol::prompt::share::{Role, Scope};
        let scope = Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            role: Role::Owner,
            mode: Mode::View,
            verify_for_ms: 6000,
            actor_label: "Alice",
            other_label: "Bob",
            vault_label: "Local",
            resource_label: "Test.txt",
        };
        assert_eq!(
            share_text(scope),
            "User: Alice\nRecipient: Bob\nVault: Local\nFile: Test.txt\nAccess: View"
        );
        assert_eq!(
            share_text(Scope {
                role: Role::Recipient,
                mode: Mode::Edit,
                actor_label: "Bob",
                other_label: "Alice",
                ..scope
            }),
            "Protected file: Test.txt\nVault: Local\nInvited by: Alice\nWindows user: Bob\nAccess: View and edit\n\nUse your enrolled security key to accept this invitation."
        );
        assert_eq!(
            share_text(Scope {
                role: Role::Remove,
                ..scope
            }),
            "User: Alice\nRecipient: Bob\nVault: Local\nFile: Test.txt\nCurrent access: View"
        );
    }

    #[test]
    fn migration_prompt_shows_the_reviewed_folder_and_fingerprint() {
        let text = migration_text(vault_protocol::prompt::migration::Scope {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
            inventory: [0xab; 32],
            entries: 20,
            bytes: 1_040,
            verify_for_ms: 30_000,
            user_label: "Test owner",
            vault_label: "Test vault",
            folder_label: "Reviewed folder",
        });
        assert_eq!(
            text,
            format!(
                "User: Test owner\nVault: Test vault\nFolder: Reviewed folder\nEntries: 20\nSize: 1040 bytes\nInventory fingerprint: {}\n\nThe offline recovery package was unlocked for this request. Original files remain outside vault protection.",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn sqlite_setup_prompt_identifies_the_database_and_operation() {
        let text = sqlite_setup_text(vault_protocol::prompt::import::Scope {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
            resource: ResourceId([4; 16]),
            length: 0,
            verify_for_ms: 4000,
            user_label: "Owner",
            vault_label: "Vault",
            document_label: "Quarterly report",
        });
        assert_eq!(
            text,
            "User: Owner\nVault: Vault\nDatabase: Quarterly report\nResource ID: 04040404040404040404040404040404\nInitialize an empty SQLite database."
        );
    }

    #[test]
    fn postgres_setup_prompt_identifies_the_key_initialization_and_database_resource() {
        let text = postgres_setup_text(vault_protocol::prompt::import::Scope {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
            resource: ResourceId([4; 16]),
            length: 0,
            verify_for_ms: 4000,
            user_label: "Owner",
            vault_label: "Vault",
            document_label: "Quarterly report",
        });
        assert_eq!(
            text,
            "User: Owner\nVault: Vault\nPostgreSQL database: Quarterly report\nResource ID: 04040404040404040404040404040404\nInitialize the collection encryption key."
        );
    }

    #[test]
    fn import_prompt_shows_the_configured_document_and_vault() {
        let text = import_text(vault_protocol::prompt::import::Scope {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
            resource: ResourceId([4; 16]),
            length: 1040,
            verify_for_ms: 30_000,
            user_label: "Test owner",
            vault_label: "Local vault",
            document_label: "draft.txt",
        });
        assert_eq!(
            text,
            "User: Test owner\nVault: Local vault\nDocument: draft.txt\nSize: 1040 bytes\n\nOffline recovery package verified for this vault."
        );
    }

    #[test]
    fn enrollment_prompt_displays_the_operation_and_approved_scope() {
        use vault_protocol::{
            RequestId, SessionId,
            prompt::{
                Binding,
                enrollment::{Creation, Purpose},
            },
        };
        let offer = Creation {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            vault: VaultId([4; 16]),
            principal: [5; 16],
            purpose: Purpose::Replacement,
            verify_for_ms: 30_000,
            user_label: "Test owner",
            vault_label: "Local vault",
            rp_id: "vault.example.invalid",
        };
        assert_eq!(
            enrollment_text(offer),
            "Replace a lost security key\nUser: Test owner\nVault: Local vault"
        );
        assert_eq!(
            replacement_review_text(offer),
            "Recovery package verified\nAffected account: Test owner\nVault: Local vault\n\nThe lost key is locked. This grants key replacement only."
        );
        assert!(
            enrollment_text(Creation {
                purpose: Purpose::Initial,
                ..offer
            })
            .starts_with("Windows identity verified\n")
        );
        assert_eq!(
            enrollment_text(Creation {
                purpose: Purpose::SharedInitial {
                    host_label: "host.example.invalid"
                },
                vault_label: "Project vault",
                ..offer
            }),
            "Host identity verified\nHost: host.example.invalid\nRecipient: Test owner\nVault: Project vault\n\nUse your own external security key."
        );
    }

    #[test]
    fn prompt_text_shows_the_approved_scope_and_local_destination() {
        let scope = Scope {
            user_label: "A. User",
            application_label: "Mexasafe Editor",
            resource_label: "Quarterly notes.txt",
            workspace_name: Some("Workspace document"),
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::Edit,
            verify_for_ms: 30_000,
            access_for_ms: 125_999,
        };
        let text = scope_text(scope);
        for label in [
            "User: A. User",
            "Application: Mexasafe Editor",
            "Access: View and edit",
            "Document: Quarterly notes.txt",
            "Destination: Protected app on this PC",
            "App workspace filename: Workspace document",
            "Vault ID: 01010101010101010101010101010101",
            "Resource ID: 02020202020202020202020202020202",
            "Application profile ID: 03030303030303030303030303030303",
            "Maximum access: 2 min 5.999 sec",
        ] {
            assert!(text.lines().any(|line| line == label));
        }
        let review = document_review(scope);
        for section in [
            "File\nQuarterly notes.txt\nApp workspace filename: Workspace document",
            "Approved app\nMexasafe Editor",
            "User\nA. User",
            "Access\nView and edit on this PC · Up to 2 min 5.999 sec",
        ] {
            assert!(review.contains(section));
        }
        assert!(!review.contains("Vault ID"));
        assert!(document_identifiers(scope).contains("Application profile ID"));
        let same_name = scope_text(Scope {
            resource: ResourceId([4; 16]),
            mode: Mode::View,
            access_for_ms: 999,
            verify_for_ms: 500,
            ..scope
        });
        assert!(same_name.lines().any(|line| line == "Access: View only"));
        assert!(
            same_name
                .lines()
                .any(|line| line == "Resource ID: 04040404040404040404040404040404")
        );
        assert!(
            same_name
                .lines()
                .any(|line| line == "Maximum access: 0.999 sec")
        );
    }
}
