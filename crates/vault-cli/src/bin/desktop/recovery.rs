//! Select offline material and review a lost-key replacement.

use std::path::Path;

use vault_cli::recovery_requests::Scope;
use vault_protocol::{
    VaultId,
    broker::{
        activity::{Entry, Event},
        recovery::State,
    },
};
use windows_sys::Win32::Foundation::HWND;

use super::dialogs::{
    IdentifierPrompt, OfflineFiles, RecoveryIssue, action_cards, enter_identifier, select_offline,
    select_recovery_setup, show_backup_recovery, show_key_replacement, show_recovery_issue,
    show_recovery_start, show_replacement_review, task_button, task_dialog,
};

fn title() -> *const u16 {
    localized_wide!(
        "Mexasafe · Lost-key recovery",
        "Mexasafe · Recuperar llave perdida"
    )
}
const REPLACE: i32 = 1330;
const CHECK: i32 = 1331;
const RESTORE: i32 = 1334;
const SET_UP: i32 = 1335;
pub(super) const UNLOCK_KEY_FILE: &str = "Mexasafe-recovery-unlock.key";
pub(super) const PACKAGE_FILE: &str = "Mexasafe-recovery-package.bin";

pub(super) enum Choice {
    LostKey { replace: bool },
    SetUp(RecoveryFiles),
}

/// Paths handed to `mexasafe-setup configure`, which repeats every check.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct RecoveryFiles {
    pub(super) setup: String,
    pub(super) unlock_key: String,
    pub(super) package: String,
}

impl RecoveryFiles {
    pub(super) fn parameters(&self) -> String {
        format!(
            r#"configure --recovery-key "{}" --recovery-package "{}""#,
            self.unlock_key, self.package
        )
    }
}

pub(super) fn plan_recovery_files(
    setup: &str,
    key_folder: &str,
    package_folder: &str,
) -> Result<RecoveryFiles, &'static str> {
    let drive = |path: &str| {
        let bytes = path.as_bytes();
        (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == br":\")
            .then(|| bytes[0].to_ascii_uppercase())
    };
    let (Some(key_drive), Some(package_drive)) = (drive(key_folder), drive(package_folder)) else {
        return Err("Choose folders on local drives, such as two USB drives.");
    };
    if key_drive == package_drive {
        return Err("Put the unlock key and the recovery package on two different drives.");
    }
    if [key_folder, package_folder, setup]
        .iter()
        .any(|path| path.contains('"'))
    {
        return Err("Choose paths without quotation marks.");
    }
    let name = Path::new(setup)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !(name.starts_with("mexasafe-setup") && name.ends_with(".exe")) {
        return Err("Choose mexasafe-setup.exe from the Mexasafe release you installed.");
    }
    let join = |folder: &str, file: &str| format!(r"{}\{file}", folder.trim_end_matches('\\'));
    Ok(RecoveryFiles {
        setup: setup.to_owned(),
        unlock_key: join(key_folder, UNLOCK_KEY_FILE),
        package: join(package_folder, PACKAGE_FILE),
    })
}

/// The newest restored-vault verification that no protected session has
/// followed yet, so the dashboard shows Recovery complete until first use.
pub(super) fn pending_restore(entries: &[Entry]) -> Option<u64> {
    let restored = entries
        .iter()
        .filter(|entry| entry.event == Event::RestoredVaultVerified)
        .map(|entry| entry.unix_seconds)
        .max()?;
    (!entries
        .iter()
        .any(|entry| entry.event == Event::SessionStarted && entry.unix_seconds >= restored))
    .then_some(restored)
}

pub(super) fn choose(window: HWND) -> Result<Option<Choice>, &'static str> {
    let choice = action_cards(
        window,
        localized_wide!("Mexasafe · Recovery options", "Mexasafe · Recuperación"),
        localized_wide!("Recovery options", "Opciones de recuperación"),
        crate::window::home::tr(
            "The vault stays locked during recovery. Choose what you need to do.",
            "La bóveda seguirá bloqueada durante la recuperación. Elige una opción.",
        ),
        &[
            task_button(
                REPLACE,
                localized_wide!(
                    "Replace a lost security key\nUse your offline recovery package and separate unlock key.",
                    "Reemplazar una llave perdida\nUsa el paquete de recuperación sin conexión y la clave de desbloqueo separada."
                ),
            ),
            task_button(
                CHECK,
                localized_wide!(
                    "Check key replacement status\nSee how a key replacement is going, or continue one that stopped.",
                    "Consultar el reemplazo de llave\nRevisa el avance o continúa un reemplazo interrumpido."
                ),
            ),
            task_button(
                RESTORE,
                localized_wide!(
                    "Recover from a verified backup\nSee the steps for restoring on a clean PC.",
                    "Recuperar un respaldo verificado\nConsulta cómo restaurar en un equipo limpio."
                ),
            ),
            task_button(
                SET_UP,
                localized_wide!(
                    "Set up recovery on this PC\nCreate the offline recovery package and separate unlock key. First setup only.",
                    "Configurar recuperación en este equipo\nCrea el paquete sin conexión y la clave por separado. Solo para la primera instalación."
                ),
            ),
        ],
    )?;
    Ok(match choice {
        REPLACE => Some(Choice::LostKey { replace: true }),
        CHECK => Some(Choice::LostKey { replace: false }),
        RESTORE => {
            show_backup_recovery(window);
            None
        }
        SET_UP => {
            let Some((setup, key, package)) = select_recovery_setup(window)? else {
                return Ok(None);
            };
            let files = plan_recovery_files(&setup, &key, &package)?;
            if Path::new(&files.unlock_key).exists() || Path::new(&files.package).exists() {
                return Err(crate::window::home::tr(
                    "A recovery file already exists there. Choose empty folders.",
                    "Ya existe un archivo de recuperación. Elige carpetas vacías.",
                ));
            }
            Some(Choice::SetUp(files))
        }
        _ => None,
    })
}

pub(super) enum Action {
    Replace {
        scope: Scope,
        files: OfflineFiles,
        already_locked: bool,
    },
    Inspect(Scope),
    VerifyReplacement(VaultId, [u8; 16]),
}

pub(super) fn prepare(
    window: HWND,
    vault: Option<VaultId>,
    replace: bool,
) -> Result<Option<Action>, &'static str> {
    let vault = vault.ok_or(crate::window::home::tr(
        "Enter the vault ID before opening lost-key recovery.",
        "Ingresa el identificador de la bóveda antes de recuperar la llave.",
    ))?;
    if !replace {
        return Ok(enter_identifier(window, IdentifierPrompt::LostCredential)?
            .map(|lost| Action::Inspect(Scope { vault, lost })));
    }
    if !show_recovery_start(window)? {
        return Ok(None);
    }
    let Some(files) = select_offline(window)? else {
        return Ok(None);
    };
    let lost = if let Some(id) = files.key_hint(vault.0) {
        let options = [
            format!(
                "{}   {:032x}",
                crate::window::home::tr(
                    "Review the ID on the recovery drive",
                    "Revisar el ID de la unidad de recuperación"
                ),
                u128::from_be_bytes(id)
            ),
            crate::window::home::tr("Enter a different key ID", "Ingresar otro ID de llave")
                .to_owned(),
        ];
        match super::dialogs::choose_option(
            window,
            localized_wide!("Which key was lost?", "¿Qué llave perdiste?"),
            localized_wide!(
                "Confirm the ID before blocking the lost key.",
                "Confirma el ID antes de bloquear la llave perdida."
            ),
            &options,
            None,
        )? {
            Some(0) => Some(id),
            Some(1) => enter_identifier(window, IdentifierPrompt::LostCredential)?,
            _ => None,
        }
    } else {
        enter_identifier(window, IdentifierPrompt::LostCredential)?
    };
    let Some(lost) = lost else { return Ok(None) };
    review_replacement(window, Scope { vault, lost }, files, false)
}

fn confirm_replacement(
    window: HWND,
    scope: Scope,
    already_locked: bool,
) -> Result<Option<Action>, &'static str> {
    let Some(files) = select_offline(window)? else {
        return Ok(None);
    };
    review_replacement(window, scope, files, already_locked)
}

fn review_replacement(
    window: HWND,
    scope: Scope,
    files: OfflineFiles,
    already_locked: bool,
) -> Result<Option<Action>, &'static str> {
    Ok(
        show_replacement_review(window, scope, already_locked)?.then_some(Action::Replace {
            scope,
            files,
            already_locked,
        }),
    )
}

pub(super) fn show_result(
    window: HWND,
    scope: Scope,
    result: Result<State, &'static str>,
    already_locked: bool,
) -> Result<Option<Action>, &'static str> {
    let (heading, content, check) = match result {
        Ok(State::MaterialRejected) | Err(_) => {
            return if show_recovery_issue(window, RecoveryIssue::PackageRejected(result.err()))? {
                confirm_replacement(window, scope, already_locked)
            } else {
                Ok(None)
            };
        }
        Ok(State::Locked | State::ReplacementInterrupted) => {
            return if show_recovery_issue(window, RecoveryIssue::ReplacementInterrupted)? {
                confirm_replacement(window, scope, true)
            } else {
                Ok(None)
            };
        }
        Ok(State::ReplacementRecord(record)) => {
            return Ok(show_key_replacement(window)?
                .then_some(Action::VerifyReplacement(scope.vault, record)));
        }
        Ok(State::Replaced) => (
            localized_wide!("Replacement complete", "Reemplazo completo"),
            crate::window::home::tr(
                "New key set up\nLost key blocked\nVault locked\n\nCheck key replacement status to continue with the new key.",
                "Llave nueva registrada\nLlave perdida bloqueada\nBóveda bloqueada\n\nConsulta el reemplazo para continuar con la nueva llave.",
            ),
            true,
        ),
        Ok(State::Unrevoked) => (
            localized_wide!("Lost key not blocked", "Llave perdida sin bloquear"),
            crate::window::home::tr(
                "Mexasafe found no record that this key was blocked.",
                "No hay registro de bloqueo de esta llave.",
            ),
            false,
        ),
        Ok(State::Declined) => (
            localized_wide!("Replacement declined", "Reemplazo rechazado"),
            crate::window::home::tr(
                "The lost key is still blocked. Check key replacement status before trying again.",
                "La llave perdida sigue bloqueada. Consulta el reemplazo antes de reintentar.",
            ),
            true,
        ),
        Ok(State::Failed) => (
            localized_wide!("Recovery failed", "Error de recuperación"),
            crate::window::home::tr(
                "Check key replacement status before trying again. The lost key can stay blocked from an earlier attempt.",
                "Consulta el reemplazo antes de reintentar. La llave perdida podría seguir bloqueada por un intento anterior.",
            ),
            true,
        ),
        Ok(State::UnsupportedKeyApi) => (
            localized_wide!(
                "Windows security-key support is unavailable",
                "Windows no tiene disponible el soporte de llaves de seguridad"
            ),
            crate::window::home::tr(
                "This attempt stopped before the lost key was blocked. Turn Windows security-key support back on, then try again. You can check key replacement status now.",
                "El intento se detuvo antes del bloqueo. Activa el soporte de llaves de seguridad en Windows y vuelve a intentarlo. Ya puedes consultar el reemplazo.",
            ),
            true,
        ),
        Ok(State::Unconfirmed | State::Pending(_)) => (
            localized_wide!(
                "Recovery result unconfirmed",
                "Resultado de recuperación sin confirmar"
            ),
            crate::window::home::tr(
                "Check key replacement status before trying again.",
                "Consulta el reemplazo antes de reintentar.",
            ),
            true,
        ),
    };
    let check_button = [task_button(
        CHECK,
        localized_wide!(
            "Check key replacement status",
            "Consultar reemplazo de llave"
        ),
    )];
    let actions = if check { &check_button[..] } else { &[] };
    let selected = task_dialog(window, title(), heading, content, actions, true)?;
    Ok((selected == CHECK).then_some(Action::Inspect(scope)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    fn recovery_files_need_two_local_drives_and_the_setup_program() {
        let files = plan_recovery_files(r"D:\Kit\mexasafe-setup-0.1.1-x64.exe", r"E:\", r"F:\Keep")
            .unwrap();
        assert_eq!(files.unlock_key, r"E:\Mexasafe-recovery-unlock.key");
        assert_eq!(files.package, r"F:\Keep\Mexasafe-recovery-package.bin");
        assert_eq!(
            files.parameters(),
            r#"configure --recovery-key "E:\Mexasafe-recovery-unlock.key" --recovery-package "F:\Keep\Mexasafe-recovery-package.bin""#
        );
        let setup = r"D:\mexasafe-setup.exe";
        assert!(plan_recovery_files(setup, r"E:\A", r"e:\B").is_err());
        assert!(plan_recovery_files(setup, r"\\server\share", r"F:\").is_err());
        assert!(plan_recovery_files(setup, r#"E:\a"b"#, r"F:\").is_err());
        assert!(plan_recovery_files(r"D:\other.exe", r"E:\", r"F:\").is_err());
    }

    #[test]
    fn recovery_complete_shows_until_a_session_starts() {
        let entry = |unix_seconds, event| Entry {
            unix_seconds,
            event,
        };
        assert_eq!(pending_restore(&[]), None);
        assert_eq!(
            pending_restore(&[
                entry(5, Event::SessionStarted),
                entry(10, Event::RestoredVaultVerified),
            ]),
            Some(10)
        );
        assert_eq!(
            pending_restore(&[
                entry(10, Event::RestoredVaultVerified),
                entry(12, Event::SessionStarted),
            ]),
            None
        );
    }

    #[test]
    #[ignore = "interactive Windows lost-key completion fixture"]
    fn replacement_completion_fixture() {
        let scope = Scope {
            vault: VaultId([3; 16]),
            lost: [4; 16],
        };
        let record = [5; 16];
        super::super::appearance::initialize();
        assert!(matches!(
            show_result(null_mut(), scope, Ok(State::ReplacementRecord(record)), false),
            Ok(Some(Action::VerifyReplacement(vault, credential)))
                if vault == scope.vault && credential == record
        ));
        assert!(matches!(
            show_result(
                null_mut(),
                scope,
                Ok(State::ReplacementRecord(record)),
                false
            ),
            Ok(None)
        ));
        super::super::appearance::release();
    }

    #[test]
    #[ignore = "interactive Windows recovery error fixture"]
    fn recovery_error_pages_fixture() {
        let scope = Scope {
            vault: VaultId([3; 16]),
            lost: [4; 16],
        };
        super::super::appearance::initialize();
        for result in [
            Err("The offline recovery package must contain exactly 80 bytes."),
            Ok(State::ReplacementInterrupted),
        ] {
            assert!(matches!(
                show_result(null_mut(), scope, result, true),
                Ok(None)
            ));
        }
        super::super::appearance::release();
    }

    #[test]
    #[ignore = "interactive Windows recovery selection and review fixture"]
    fn recovery_entry_and_review_fixture() {
        let scope = Scope {
            vault: VaultId([3; 16]),
            lost: [4; 16],
        };
        super::super::appearance::initialize();
        assert!(matches!(
            prepare(null_mut(), Some(scope.vault), true),
            Ok(None)
        ));
        assert_eq!(show_replacement_review(null_mut(), scope, false), Ok(true));
        assert_eq!(show_replacement_review(null_mut(), scope, true), Ok(false));
        super::super::appearance::release();
    }
}
