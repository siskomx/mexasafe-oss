//! Interactive entry to the same pinned installer and restore commands.
use crate::{prereq, win};
use std::{path::Path, ptr::null_mut};
use windows::{
    Win32::{
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        },
        UI::Shell::{
            FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_NODEREFERENCELINKS, FOS_PATHMUSTEXIST,
            FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
        },
    },
    core::{HRESULT, HSTRING},
};
use windows_sys::{
    Win32::{
        System::{
            DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard},
            Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        },
        UI::{
            Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

fn prompt(text: &str, flags: u32) -> i32 {
    let text = HSTRING::from(text);
    // SAFETY: the text lives until this synchronous dialog returns.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            w!("Mexasafe"),
            flags | MB_SETFOREGROUND,
        )
    }
}

pub(super) fn failure(reason: &str) {
    let help = if SPANISH.get() {
        "No se completó la configuración. Conserva los archivos de recuperación y revisa el detalle antes de continuar.\n\nDetalle técnico"
    } else {
        "Setup did not finish. Keep your recovery files and review the details before continuing.\n\nTechnical details"
    };
    prompt(&format!("{help}\n{reason}"), MB_ICONERROR);
}

fn choose(title: &str) -> Result<Option<String>, String> {
    // SAFETY: COM initialized on this thread. Release the shell-allocated string
    // even when converting a non-Unicode path fails.
    unsafe {
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| e.to_string())?;
        dialog
            .SetTitle(&HSTRING::from(title))
            .map_err(|e| e.to_string())?;
        dialog
            .SetOptions(
                FOS_PICKFOLDERS
                    | FOS_FORCEFILESYSTEM
                    | FOS_DONTADDTORECENT
                    | FOS_NODEREFERENCELINKS
                    | FOS_PATHMUSTEXIST,
            )
            .map_err(|e| e.to_string())?;
        if let Err(error) = dialog.Show(None) {
            if error.code() == HRESULT(0x800704c7u32 as i32) {
                return Ok(None);
            }
            return Err(error.to_string());
        }
        let path = dialog
            .GetResult()
            .and_then(|item| item.GetDisplayName(SIGDN_FILESYSPATH))
            .map_err(|e| e.to_string())?;
        let value = path.to_string().map_err(|e| e.to_string());
        CoTaskMemFree(Some(path.0.cast()));
        value.map(Some)
    }
}

fn clipboard_pin() -> Option<String> {
    // SAFETY: read only a bounded UTF-16 SHA-256 pin after explicit consent.
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return None;
        }
        let data = GetClipboardData(13); // CF_UNICODETEXT
        let pin = if !data.is_null() && GlobalSize(data) >= 130 {
            let ptr = GlobalLock(data).cast::<u16>();
            if ptr.is_null() {
                None
            } else {
                let chars = std::slice::from_raw_parts(ptr, 65);
                let value = (chars[64] == 0)
                    .then(|| String::from_utf16(&chars[..64]).ok())
                    .flatten();
                GlobalUnlock(data);
                value
            }
        } else {
            None
        };
        CloseClipboard();
        pin.filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

pub(super) fn start(args: &[String]) -> Result<(), String> {
    let sid = win::current_user()?.sid;
    if !win::is_elevated() {
        if args.len() > 1 {
            return Err("Windows administrator approval is required.".into());
        }
        let executable = std::env::current_exe().map_err(|e| e.to_string())?;
        let path = HSTRING::from(executable.as_os_str());
        let arguments = HSTRING::from(format!("wizard {sid}"));
        use windows_sys::Win32::{
            Foundation::{CloseHandle, WAIT_OBJECT_0},
            System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
        };
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: w!("runas"),
            lpFile: path.as_ptr(),
            lpParameters: arguments.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        // SAFETY: pointers remain live and the returned process handle is closed once.
        let mut code = 0;
        let finished = unsafe {
            if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
                return Err("Windows did not start setup.".into());
            }
            let ok = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(info.hProcess, &mut code) != 0;
            CloseHandle(info.hProcess);
            ok
        };
        if !finished {
            return Err("Could not confirm setup completion. Open Mexasafe from Start.".into());
        }
        // Only the original unelevated process launches the installed desktop.
        if let Some(mode) = match code {
            20 => Some("--setup-en"),
            21 => Some("--setup-es"),
            22 => Some("--restore-en"),
            23 => Some("--restore-es"),
            _ => None,
        } {
            let dir = Path::new(&win::program_files()?).join("Mexasafe");
            std::process::Command::new(dir.join("vault-desktop.exe"))
                .current_dir(dir)
                .arg(mode)
                .spawn()
                .map_err(|_| "Open Mexasafe from Start to continue.".to_owned())?;
        }
        return Ok(());
    }
    if args.get(1).is_some_and(|owner| owner != &sid) {
        return Err("Sign in as the PC owner to use guided setup. For another Windows account, use setup with --owner.".into());
    }
    // SAFETY: this entry owns its single-threaded COM apartment.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() }.map_err(|e| e.to_string())?;
    GUIDED.set(true);
    let result = guide(args.len() == 2);
    unsafe { CoUninitialize() };
    result?;
    if let Some(code) = HANDOFF.get() {
        std::process::exit(code);
    }
    Ok(())
}

thread_local! {
    static HANDOFF: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    static SPANISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static GUIDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn task_warning(error: &str) {
    if GUIDED.get() {
        prompt(
            &format!(
                "Automatic backup unavailable. Use Backups to make a manual copy.\nNo hay respaldo automático. Usa Respaldos para crear una copia manual.\n\n{error}"
            ),
            MB_ICONWARNING,
        );
    }
}

fn tr(en: &'static str, es: &'static str) -> &'static str {
    if SPANISH.get() { es } else { en }
}

// The shell owns the modal dialog. Every label stays alive until it returns.
fn page(title: &str, body: &str, default: i32, actions: &[(i32, String)]) -> Result<i32, String> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
        TDF_USE_COMMAND_LINKS, TaskDialogIndirect,
    };
    let title = HSTRING::from(title);
    let body = HSTRING::from(body);
    let labels: Vec<_> = actions
        .iter()
        .map(|(_, label)| HSTRING::from(label.as_str()))
        .collect();
    let buttons: Vec<_> = actions
        .iter()
        .zip(&labels)
        .map(|((id, _), label)| TASKDIALOG_BUTTON {
            nButtonID: *id,
            pszButtonText: label.as_ptr(),
        })
        .collect();
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: w!("Mexasafe"),
        pszMainInstruction: title.as_ptr(),
        pszContent: body.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: default,
        cxWidth: 300,
        ..Default::default()
    };
    let mut choice = IDCANCEL;
    // SAFETY: all pointers above are valid for this synchronous call.
    let hr = unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) };
    if hr < 0 {
        return Err(format!("Windows TaskDialog: {hr:#x}"));
    }
    Ok(choice)
}

fn guide(handoff: bool) -> Result<(), String> {
    if crate::payload::PAYLOAD.is_empty() {
        return Err("This developer executable has no installer inside. Download the packaged Mexasafe setup EXE. / Descarga el instalador completo de Mexasafe.".into());
    }
    let spanish = match page(
        "Mexasafe",
        "Choose your language / Elige tu idioma",
        100,
        &[(100, "English".into()), (101, "Español".into())],
    )? {
        100 => false,
        101 => true,
        _ => return Ok(()),
    };
    SPANISH.set(spanish);
    let restore = match page(
        tr("What would you like to do?", "¿Qué quieres hacer?"),
        if crate::payload::WINFSP_MSI.is_some() {
            tr("This installer includes Mexasafe and the WinFsp driver. No other downloads are needed.", "El instalador incluye Mexasafe y el controlador WinFsp. No necesitas descargar nada más.")
        } else {
            tr("This build requires WinFsp to be installed first.", "Esta versión requiere que WinFsp ya esté instalado.")
        },
        100,
        &[
            (100, tr("Protect a folder\nYou need a Security Key NFC by Yubico (other models do not work here yet) and a USB drive for recovery.", "Proteger una carpeta\nNecesitas una Security Key NFC de Yubico (otros modelos aún no funcionan aquí) y una memoria USB para recuperación.").into()),
            (101, tr("Restore a backup\nOn a clean PC, connect your recovery drives and locate the dated backup.", "Restaurar un respaldo\nEn un equipo limpio, conecta las unidades de recuperación y localiza el respaldo con fecha.").into()),
        ],
    )? {
        100 => false, 101 => true, _ => return Ok(()),
    };
    if vault_protocol::windows::security_key_api_version()
        < vault_protocol::windows::MIN_SECURITY_KEY_API_VERSION
        && prompt(
            tr(
                "Windows cannot verify a security key here. You can prepare a vault, but unlocking and replacing a key require a compatible PC. Continue?",
                "Windows no puede verificar una llave aquí. Puedes preparar una bóveda, pero necesitas un equipo compatible para abrirla o reemplazar la llave. ¿Continuar?",
            ),
            MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2,
        ) != IDOK
    {
        return Ok(());
    }
    let mut args = vec![if restore {
        "restore".to_owned()
    } else {
        "setup".to_owned()
    }];
    if let Some(expected) = prereq::test_signer() {
        let mut heading = tr("Verify this test build", "Verifica la versión de prueba");
        loop {
            if page(
                heading,
                tr(
                    "Use a disposable test PC only. Installing will trust every program signed by this test certificate on this PC.\n\nCopy the 64-character SignerSha256 from the trusted release message. No certificate file is needed.",
                    "Usa solo un equipo de pruebas desechable. Al instalar, el equipo confiará en todos los programas firmados con este certificado de prueba.\n\nCopia los 64 caracteres de SignerSha256 del mensaje de distribución confiable. No necesitas un archivo de certificado.",
                ),
                IDCANCEL,
                &[(
                    100,
                    tr("Verify from clipboard", "Verificar desde el portapapeles").into(),
                )],
            )? != 100
            {
                return Ok(());
            }
            match clipboard_pin() {
                Some(pin) if pin.eq_ignore_ascii_case(&crate::manifest::hex(&expected)) => {
                    args.extend(["--signer-sha256".into(), pin]);
                    break;
                }
                Some(_) => {
                    return Err(tr(
                        "Signer mismatch. Do not install this copy.",
                        "La firma no coincide. No instales esta copia.",
                    )
                    .into());
                }
                None => {
                    heading = tr(
                        "Copy only the 64 characters and try again",
                        "Copia solo los 64 caracteres e inténtalo de nuevo",
                    )
                }
            }
        }
    }
    let titles = if restore {
        vec![
            tr("Dated backup folder", "Carpeta del respaldo con fecha"),
            tr("Empty destination folder", "Carpeta de destino vacía"),
        ]
    } else {
        vec![
            tr("Folder to protect", "Carpeta que quieres proteger"),
            tr("Recovery USB drive", "Unidad USB de recuperación"),
            tr(
                "Recovery package folder",
                "Carpeta del paquete de recuperación",
            ),
        ]
    };
    let mut paths = vec![String::new(); titles.len()];
    loop {
        let ready = paths.iter().all(|p| !p.is_empty());
        let mut actions: Vec<_> = titles
            .iter()
            .zip(&paths)
            .enumerate()
            .map(|(i, (title, path))| {
                let hint = if !path.is_empty() {
                    path.as_str()
                } else {
                    match (restore, i) {
                        (false, 1) => tr(
                            "Gets you back in if you lose your security key. Choose the drive itself, for example E:\\",
                            "Te devuelve el acceso si pierdes tu llave. Elige la unidad, por ejemplo E:\\",
                        ),
                        (false, 2) => tr(
                            "The other half of your recovery. Any folder on a different drive, best on a second USB.",
                            "La otra mitad de tu recuperación. Cualquier carpeta en otra unidad, de preferencia una segunda USB.",
                        ),
                        _ => tr("Choose a local folder", "Elige una carpeta local"),
                    }
                };
                (100 + i as i32, format!("{}. {title}\n{hint}", i + 1))
            })
            .collect();
        if ready {
            actions.push((
                110,
                if restore {
                    tr("Install and restore", "Instalar y restaurar")
                } else {
                    tr("Install Mexasafe", "Instalar Mexasafe")
                }
                .into(),
            ));
        }
        let body = if restore {
            tr(
                "Keep your recovery drives connected. After restoring, replace your key and unlock to see your files.",
                "Mantén conectadas las unidades de recuperación. Después de restaurar, reemplaza la llave y desbloquea para ver los archivos.",
            )
        } else {
            tr(
                "Nothing in your folder changes yet. Mexasafe opens after this and shows the next step until the folder is protected. Without your security key, you need both recovery locations to open your files, so keep them apart.",
                "Tu carpeta no cambia todavía. Después se abre Mexasafe y muestra el siguiente paso hasta proteger la carpeta. Sin tu llave, necesitas ambas ubicaciones de recuperación para abrir tus archivos: guárdalas por separado.",
            )
        };
        let action = page(
            if ready {
                tr(
                    "Review or change your choices",
                    "Revisa o cambia tus opciones",
                )
            } else {
                tr("Choose each location", "Elige cada ubicación")
            },
            body,
            IDCANCEL,
            &actions,
        )?;
        if action == 110 && ready {
            break;
        }
        if !(100..100 + titles.len() as i32).contains(&action) {
            return Ok(());
        }
        let i = (action - 100) as usize;
        let Some(path) = choose(titles[i])? else {
            continue;
        };
        if restore
            && i == 1
            && !std::fs::read_dir(&path).is_ok_and(|mut entries| entries.next().is_none())
        {
            prompt(
                tr(
                    "Choose an empty folder for the restored files.",
                    "Elige una carpeta vacía para los archivos restaurados.",
                ),
                MB_ICONWARNING,
            );
            continue;
        }
        if !restore
            && i == 0
            && vault_protocol::in_onedrive(&path)
            && prompt(
                tr(
                    "This folder is in OneDrive. Each time it locks, OneDrive can treat your files as deleted and remove them from your other devices. Readable copies can also stay online, outside Mexasafe.\n\nA folder outside OneDrive is safer. Use this one anyway?",
                    "Esta carpeta está en OneDrive. Cada vez que se bloquee, OneDrive puede tratar tus archivos como borrados y quitarlos de tus otros dispositivos. También pueden quedar copias legibles en línea, fuera de Mexasafe.\n\nEs más seguro usar una carpeta fuera de OneDrive. ¿Usar esta de todos modos?",
                ),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            ) != IDYES
        {
            continue;
        }
        if !restore && i > 0 {
            if i == 1
                && !(path.len() == 3
                    && path.ends_with(":\\")
                    && path.as_bytes()[0].is_ascii_alphabetic())
            {
                prompt(
                    tr(
                        "Select the USB drive itself under This PC, for example E:\\",
                        "Elige la unidad USB en Este equipo, por ejemplo E:\\",
                    ),
                    MB_ICONWARNING,
                );
                continue;
            }
            if i == 1 {
                use crate::configure::UnlockDrive;
                let problem = match crate::configure::unlock_drive_problem(&path) {
                    Ok(None) => None,
                    Ok(Some(UnlockDrive::Windows)) => Some(tr(
                        "Choose a USB drive, not the Windows drive. The recovery key must survive the loss of this PC.",
                        "Elige una memoria USB, no la unidad de Windows. La clave de recuperación debe sobrevivir a la pérdida de este equipo.",
                    )),
                    Ok(Some(UnlockDrive::NoPermissions)) => Some(tr(
                        "This drive uses FAT32 or exFAT, which cannot protect the recovery key. Use a USB drive formatted as NTFS.\n\nTo change the format, right-click the drive in This PC and choose Format. Formatting erases everything on the drive, so copy its files elsewhere first.",
                        "Esta unidad usa FAT32 o exFAT, que no pueden proteger la clave de recuperación. Usa una memoria USB con formato NTFS.\n\nPara cambiar el formato, haz clic derecho en la unidad en Este equipo y elige Formatear. Al formatear se borra todo, así que copia antes sus archivos a otro lugar.",
                    )),
                    Err(_) => Some(tr(
                        "This drive could not be checked. Reconnect it and try again.",
                        "No se pudo comprobar esta unidad. Vuelve a conectarla e inténtalo de nuevo.",
                    )),
                };
                if let Some(problem) = problem {
                    prompt(problem, MB_ICONWARNING);
                    continue;
                }
            }
            let other = &paths[3 - i];
            if !other.is_empty()
                && path
                    .get(..2)
                    .is_some_and(|d| d.eq_ignore_ascii_case(other.get(..2).unwrap_or_default()))
            {
                prompt(
                    tr(
                        "Use separate drives for the USB key and recovery package.",
                        "Usa unidades distintas para la clave USB y el paquete.",
                    ),
                    MB_ICONWARNING,
                );
                continue;
            }
            let names = if i == 1 {
                [
                    "Mexasafe-recovery-unlock.key",
                    "Mexasafe-backup-unlock.key",
                    "Mexasafe-backup-check.txt",
                ]
            } else {
                [
                    "Mexasafe-recovery-package.bin",
                    "Mexasafe-backup.mxrec",
                    "Mexasafe.mxrec",
                ]
            };
            if names
                .iter()
                .any(|name| Path::new(&path).join(name).try_exists().unwrap_or(true))
            {
                prompt(
                    tr(
                        "Recovery files already exist or cannot be checked. Choose another location.",
                        "Ya hay archivos de recuperación o no se pueden comprobar. Elige otra ubicación.",
                    ),
                    MB_ICONWARNING,
                );
                continue;
            }
        }
        if !restore
            && paths.iter().enumerate().any(|(j, old)| {
                if old.is_empty() || (i != 0 && j != 0) {
                    return false;
                }
                let (folder, location) = if i == 0 { (&path, old) } else { (old, &path) };
                j != i && Path::new(&location.to_lowercase()).starts_with(folder.to_lowercase())
            })
        {
            prompt(
                tr(
                    "Keep recovery files outside the protected folder.",
                    "Guarda los archivos de recuperación fuera de la carpeta protegida.",
                ),
                MB_ICONWARNING,
            );
            continue;
        }
        paths[i] = path;
    }
    if restore {
        args.extend([
            "--backup".into(),
            paths[0].clone(),
            "--protected-folder".into(),
            paths[1].clone(),
        ]);
    } else {
        args.extend([
            "--protected-folder".into(),
            paths[0].clone(),
            "--recovery-key".into(),
            Path::new(&paths[1])
                .join("Mexasafe-recovery-unlock.key")
                .display()
                .to_string(),
            "--recovery-package".into(),
            Path::new(&paths[2])
                .join("Mexasafe-recovery-package.bin")
                .display()
                .to_string(),
        ]);
    }
    // A configuration error can leave a provisioned, stopped installation.
    // Resume through configure only for this owner's phase-one policy.
    // Setup itself starts over after an interrupted setup or restore.
    if !restore
        && !crate::setup::is_unfinished()
        && let Ok((key, policy, _)) = crate::configure::installed_policy()
    {
        let generation = key
            .get("SetupGeneration")?
            .map(|(_, value)| value)
            .unwrap_or_default();
        let scope = crate::configure::scope(&policy, &generation)?;
        if scope.owner_sid != win::current_user()?.sid {
            return Err(tr("Sign in as the original folder owner to finish setup.", "Inicia sesión como propietario original de la carpeta para completar la configuración.").into());
        }
        if prompt(
            tr(
                "Continue configuring the existing installation?",
                "¿Continuar la configuración existente?",
            ),
            MB_OKCANCEL | MB_DEFBUTTON2,
        ) != IDOK
        {
            return Ok(());
        }
        args[0] = "configure".to_owned();
        if args.get(1).is_some_and(|arg| arg == "--signer-sha256") {
            let pin = super::hex_option(&super::options(&args[1..])?, "signer-sha256")?;
            prereq::trust_test_signer(pin)?;
            args.drain(1..3);
        }
    }
    println!(
        "{}",
        tr(
            "Installing. This can take several minutes. Keep this window open.",
            "Instalando. Puede tardar varios minutos. No cierres esta ventana.",
        )
    );
    super::run(&args)?;
    if handoff {
        HANDOFF.set(Some(20 + i32::from(spanish) + 2 * i32::from(restore)));
        return Ok(());
    }
    let next = if restore {
        tr(
            "Backup restored. Open Mexasafe as the folder owner. Choose Recovery, then Lost key or recovery to replace the locked key. Unlock and check your files.",
            "Respaldo restaurado. Abre Mexasafe como propietario. En Recuperación, reemplaza la llave bloqueada. Desbloquea y verifica tus archivos.",
        )
    } else {
        tr(
            "Mexasafe is installed, but your folder is not protected yet.\n\nOpen Mexasafe from Start. Home shows the next step until everything is done.",
            "Mexasafe está instalado, pero tu carpeta aún no está protegida.\n\nAbre Mexasafe desde Inicio. La pantalla Inicio muestra el siguiente paso hasta terminar.",
        )
    };
    prompt(next, MB_ICONINFORMATION);
    Ok(())
}
