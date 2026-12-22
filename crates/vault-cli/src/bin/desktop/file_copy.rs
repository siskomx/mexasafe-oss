//! Review and submit local copies without changing the originals.

use crate::window::home::tr;
use std::{
    fmt::Write,
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, ResourceId, SessionId, VaultId,
    broker::{
        Refusal,
        export::valid_windows_file_name,
        file_copy::{Request, Source, State},
    },
    windows::{BrokerOpenError, request_machine_file_copy},
};
use windows_sys::Win32::Foundation::HWND;
use zeroize::Zeroizing;

use super::dialogs::{self, IdentifierPrompt, task_button, task_dialog};

fn title() -> *const u16 {
    localized_wide!(
        "Mexasafe · Add to local vault",
        "Mexasafe · Agregar a la bóveda local"
    )
}
const IMPORT: i32 = 1350;
const USE_FILE: i32 = 1351;
const CHECK: i32 = 1352;
const CHOOSE_COPIES: i32 = 1353;
const CHOOSE_CREATE: i32 = 1354;
const CHOOSE_FOLDER: i32 = 1355;

#[derive(Clone, Copy)]
pub(super) struct Destination {
    vault: VaultId,
    target: DestinationTarget,
}

#[derive(Clone, Copy)]
enum DestinationTarget {
    Anchor(ResourceId),
    Explorer(SessionId),
}

impl Destination {
    pub(super) fn anchored(vault: VaultId, anchor: ResourceId) -> Self {
        Self {
            vault,
            target: DestinationTarget::Anchor(anchor),
        }
    }

    pub(super) fn explorer(vault: VaultId, folder: SessionId) -> Self {
        Self {
            vault,
            target: DestinationTarget::Explorer(folder),
        }
    }

    fn request(self, source: Source<'_>) -> Request<'_> {
        let vault = self.vault;
        match self.target {
            DestinationTarget::Explorer(folder) => Request::StartInFolder {
                vault,
                folder,
                source,
            },
            DestinationTarget::Anchor(anchor) => match source {
                Source::File(source) => Request::Start {
                    vault,
                    anchor,
                    source,
                },
                Source::Folder(source) => Request::StartFolder {
                    vault,
                    anchor,
                    source,
                },
                Source::Empty(name) => Request::Create {
                    vault,
                    anchor,
                    name,
                },
            },
        }
    }
}

pub(super) struct BatchReceipt {
    pub(super) vault: VaultId,
    imported: Vec<ImportedFile>,
    stopped: Option<Stop>,
    remaining: usize,
    origin: Origin,
    folder_source: Option<Zeroizing<String>>,
}

enum Origin {
    Copy,
    Create,
    Receipt,
    Folder(Option<u32>),
}

struct ImportedFile {
    resource: ResourceId,
    name: Option<Zeroizing<String>>,
}

#[derive(Clone, Copy)]
enum Stop {
    Result(RequestId, State),
    Refused,
    Unavailable,
}

pub(super) enum Action {
    UseFile(ResourceId),
    Check(RequestId, Option<Zeroizing<String>>),
    Close,
}

pub(super) enum Selection {
    Copies(Vec<Zeroizing<String>>),
    Create(Zeroizing<String>),
    Folder(Zeroizing<String>),
}

pub(super) fn prepare(
    window: HWND,
    offers_folder: bool,
) -> Result<Option<Selection>, &'static str> {
    let mut actions = vec![
        task_button(
            CHOOSE_CREATE,
            localized_wide!("Create new file", "Crear archivo"),
        ),
        task_button(
            CHOOSE_COPIES,
            localized_wide!("Import existing files", "Importar archivos"),
        ),
    ];
    if offers_folder {
        actions.push(task_button(
            CHOOSE_FOLDER,
            localized_wide!("Import an existing folder", "Importar una carpeta"),
        ));
    }
    let action = task_dialog(
        window,
        title(),
        localized_wide!("Add to local vault", "Agregar a la bóveda local"),
        if offers_folder {
            tr(
                "Add files or a folder to Mexasafe. Originals stay in place.",
                "Agrega archivos o una carpeta a Mexasafe. Los originales se mantendrán en su lugar.",
            )
        } else {
            tr(
                "Add files to the selected vault folder.",
                "Agrega archivos a la carpeta seleccionada de la bóveda.",
            )
        },
        &actions,
        false,
    )?;
    match action {
        CHOOSE_CREATE => {
            dialogs::enter_new_file_name(window).map(|name| name.map(Selection::Create))
        }
        CHOOSE_COPIES => prepare_copies(window).map(|paths| paths.map(Selection::Copies)),
        CHOOSE_FOLDER if offers_folder => dialogs::select_source(window)
            .map(|path| path.map(|path| Selection::Folder(Zeroizing::new(path)))),
        _ => Ok(None),
    }
}

fn prepare_copies(window: HWND) -> Result<Option<Vec<Zeroizing<String>>>, &'static str> {
    let Some(paths) = dialogs::select_import_copies(window)? else {
        return Ok(None);
    };
    let mut review = Zeroizing::new(String::from(tr(
        "Source files stay outside vault protection. Each copy requires hardware-key approval.\n",
        "Los originales quedan fuera de la protección de la bóveda. Autoriza cada copia con la llave de seguridad.\n",
    )));
    for path in &paths {
        let (_, name) = path.rsplit_once('\\').ok_or(tr(
            "Choose a file on a local drive.",
            "Elige un archivo de una unidad local.",
        ))?;
        if !valid_windows_file_name(name) {
            return Err(tr(
                "One of the selected file names is unsupported.",
                "Uno de los nombres de archivo no es compatible.",
            ));
        }
        review.push('\n');
        review.push_str(name);
    }
    let button = if paths.len() == 1 {
        localized_wide!("Import copy", "Importar copia")
    } else {
        localized_wide!("Import copies", "Importar copias")
    };
    let selected = task_dialog(
        window,
        title(),
        localized_wide!(
            "Add to the selected vault folder",
            "Agregar a la carpeta elegida de la bóveda"
        ),
        &review,
        &[task_button(IMPORT, button)],
        false,
    )?;
    Ok((selected == IMPORT).then_some(paths))
}

pub(super) fn submit(destination: Destination, selection: Selection) -> BatchReceipt {
    match selection {
        Selection::Create(name) => create_file(destination, name),
        Selection::Copies(paths) => import_copies(destination, paths),
        Selection::Folder(path) => import_folder(destination, path),
    }
}

fn import_folder(destination: Destination, source: Zeroizing<String>) -> BatchReceipt {
    let mut receipt = BatchReceipt {
        vault: destination.vault,
        imported: Vec::new(),
        stopped: None,
        remaining: 0,
        origin: Origin::Folder(None),
        folder_source: None,
    };
    let Ok(ticket) = request_id() else {
        receipt.stopped = Some(Stop::Unavailable);
        return receipt;
    };
    let request = destination.request(Source::Folder(&source));
    match start(ticket, request, destination.vault) {
        Ok(State::FolderCommitted(count)) => receipt.origin = Origin::Folder(Some(count)),
        Ok(state) => receipt.stopped = Some(Stop::Result(ticket, state)),
        Err(reason) => receipt.stopped = Some(reason),
    }
    receipt.folder_source = Some(source);
    receipt
}

fn create_file(destination: Destination, name: Zeroizing<String>) -> BatchReceipt {
    let mut result = BatchReceipt {
        vault: destination.vault,
        imported: Vec::new(),
        stopped: None,
        remaining: 0,
        origin: Origin::Create,
        folder_source: None,
    };
    let Ok(ticket) = request_id() else {
        result.stopped = Some(Stop::Unavailable);
        return result;
    };
    let request = destination.request(Source::Empty(&name));
    match start(ticket, request, destination.vault) {
        Ok(State::Committed(resource)) => result.imported.push(ImportedFile {
            resource,
            name: Some(name),
        }),
        Ok(state) => result.stopped = Some(Stop::Result(ticket, state)),
        Err(reason) => result.stopped = Some(reason),
    }
    result
}

fn import_copies(destination: Destination, paths: Vec<Zeroizing<String>>) -> BatchReceipt {
    let mut result = BatchReceipt {
        vault: destination.vault,
        imported: Vec::new(),
        stopped: None,
        remaining: 0,
        origin: Origin::Copy,
        folder_source: None,
    };
    let mut paths = paths.into_iter();
    while let Some(source) = paths.next() {
        let Ok(ticket) = request_id() else {
            result.stopped = Some(Stop::Unavailable);
            result.remaining = paths.len() + 1;
            break;
        };
        let request = destination.request(Source::File(&source));
        match start(ticket, request, destination.vault) {
            Ok(State::Committed(resource)) => {
                let name = source
                    .rsplit_once('\\')
                    .map(|(_, name)| Zeroizing::new(name.to_owned()));
                result.imported.push(ImportedFile { resource, name });
            }
            Ok(state) => result.stopped = Some(Stop::Result(ticket, state)),
            Err(reason) => result.stopped = Some(reason),
        }
        if result.stopped.is_some() {
            result.remaining = paths.len();
            break;
        }
    }
    result
}

fn start(ticket: RequestId, request: Request<'_>, vault: VaultId) -> Result<State, Stop> {
    let now = Instant::now();
    let initial = request_machine_file_copy(ticket, request, now + Duration::from_secs(3));
    match initial {
        Ok(Ok(State::Pending)) | Err(BrokerOpenError::Unconfirmed(_)) => {}
        Ok(Ok(state)) => return Ok(state),
        Ok(Err(Refusal::Denied)) => return Err(Stop::Refused),
        Ok(Err(Refusal::Unavailable)) | Err(BrokerOpenError::BeforeSubmission(_)) => {
            return Err(Stop::Unavailable);
        }
    }
    let deadline = now + Duration::from_secs(130);
    let mut last = State::Unconfirmed;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(350));
        let Ok(id) = request_id() else { break };
        let until = deadline.min(Instant::now() + Duration::from_secs(2));
        match request_machine_file_copy(id, Request::Status { vault, ticket }, until) {
            Ok(Ok(State::Pending)) => last = State::Pending,
            Ok(Ok(state)) => return Ok(state),
            _ => last = State::Unconfirmed,
        }
    }
    Ok(last)
}

pub(super) fn enter_ticket(window: HWND) -> Result<Option<RequestId>, &'static str> {
    dialogs::enter_identifier(window, IdentifierPrompt::FileCopyReceipt)
        .map(|ticket| ticket.map(RequestId))
}

pub(super) fn check(
    vault: VaultId,
    ticket: RequestId,
    folder_source: Option<Zeroizing<String>>,
) -> Result<BatchReceipt, &'static str> {
    let result = request_machine_file_copy(
        request_id()?,
        Request::Status { vault, ticket },
        Instant::now() + Duration::from_secs(3),
    );
    let mut receipt = BatchReceipt {
        vault,
        imported: Vec::new(),
        stopped: None,
        remaining: 0,
        origin: Origin::Receipt,
        folder_source,
    };
    match result {
        Ok(Ok(State::Committed(resource))) => receipt.imported.push(ImportedFile {
            resource,
            name: None,
        }),
        Ok(Ok(State::FolderCommitted(count))) => receipt.origin = Origin::Folder(Some(count)),
        Ok(Ok(state)) => receipt.stopped = Some(Stop::Result(ticket, state)),
        Ok(Err(Refusal::Denied)) => {
            return Err(tr(
                "This import receipt is unavailable for the current sign-in.",
                "El comprobante de importación no está disponible en esta sesión de Windows.",
            ));
        }
        _ => receipt.stopped = Some(Stop::Result(ticket, State::Unconfirmed)),
    }
    Ok(receipt)
}

pub(super) fn show_result(window: HWND, receipt: BatchReceipt) -> Result<Action, &'static str> {
    let mut message = Zeroizing::new(match receipt.origin {
        Origin::Create if !receipt.imported.is_empty() => tr(
            "An empty protected file was created.",
            "Se creó un archivo protegido vacío.",
        )
        .to_owned(),
        Origin::Copy => localized_format!(
            "{} copied to the vault. Source files remain outside vault protection.",
            "Archivos copiados a la bóveda: {}. Los originales quedan fuera de su protección.",
            receipt.imported.len()
        ),
        Origin::Receipt if !receipt.imported.is_empty() => tr(
            "The vault confirmed the protected file.",
            "La bóveda confirmó el archivo protegido.",
        )
        .to_owned(),
        Origin::Folder(Some(1)) => tr(
            "1 file copied to the vault. Original files remain outside vault protection.",
            "Se copió un archivo a la bóveda. Los originales quedan fuera de su protección.",
        )
        .into(),
        Origin::Folder(Some(count)) => localized_format!(
            "{count} files copied to the vault. Original files remain outside vault protection.",
            "Se copiaron {count} archivos a la bóveda. Los originales quedan fuera de su protección."
        ),
        _ => String::new(),
    });
    if matches!(receipt.origin, Origin::Folder(Some(_)))
        && let Some(source) = &receipt.folder_source
    {
        let _ = write!(
            message,
            "\n\n{}\n{}",
            tr("Original folder", "Carpeta original"),
            source.as_str()
        );
    }
    for file in &receipt.imported {
        if let Some(name) = &file.name {
            let _ = write!(message, "\n\n{name}", name = name.as_str());
        }
        let _ = write!(
            message,
            "\n{}  {:032x}",
            tr("Protected file ID", "ID del archivo protegido"),
            u128::from_be_bytes(file.resource.0)
        );
    }
    if !receipt.imported.is_empty() {
        message.push_str(
            tr("\n\nOpening a copy requires a vault grant and an approved app for that file.", "\n\nPara abrir la copia necesitas permisos de la bóveda y una aplicación autorizada para el archivo."),
        );
    }
    if receipt.remaining != 0 {
        let _ = write!(
            message,
            "\n\n{} {}",
            receipt.remaining,
            tr(
                "remaining files were left for a separate import.",
                "archivos pendientes para otra importación."
            )
        );
    }
    let mut buttons = Vec::new();
    let mut check = None;
    match receipt.stopped {
        None => {}
        Some(Stop::Refused) => message.push_str(tr(
            "\n\nThis destination requires permission to add files.",
            "\n\nNecesitas permiso para agregar archivos en este destino.",
        )),
        Some(Stop::Unavailable) => message.push_str(tr(
            "\n\nMexasafe could not start the file request.",
            "\n\nMexasafe no pudo iniciar la solicitud.",
        )),
        Some(Stop::Result(ticket, state)) => {
            message.push_str(match state {
                State::Declined => tr("\n\nThe file request was declined or canceled.", "\n\nSe rechazó o canceló la solicitud."),
                State::Failed => tr("\n\nThe file request failed.", "\n\nFalló la solicitud del archivo."),
                State::Pending => tr("\n\nThe file request is still pending.", "\n\nLa solicitud del archivo sigue pendiente."),
                State::NameOccupied => tr("\n\nThis folder already contains a file or folder with that name.", "\n\nYa existe un archivo o una carpeta con ese nombre."),
                State::FolderFull => tr("\n\nThe selected folder has reached its entry limit.", "\n\nLa carpeta alcanzó el límite de elementos."),
                State::QuotaExceeded => tr("\n\nThe vault has reached its storage limit.", "\n\nLa bóveda alcanzó su límite de almacenamiento."),
                State::StorageFull => tr("\n\nThe drive holding the vault is full.", "\n\nLa unidad donde se encuentra la bóveda está llena."),
                State::SourceChanged => tr("\n\nThe source no longer matches the file reviewed for import. Select it again to retry.", "\n\nEl archivo de origen cambió tras la revisión. Vuelve a elegirlo para reintentar."),
                State::SourceUnavailable => tr("\n\nMexasafe could not read the selected local file.", "\n\nMexasafe no pudo leer el archivo local seleccionado."),
                State::DestinationChanged => tr("\n\nThe vault folder changed during the request. Select the destination again.", "\n\nLa carpeta cambió durante la solicitud. Vuelve a elegir el destino."),
                State::Unconfirmed => tr("\n\nThe file request could not be confirmed. Check its receipt before retrying.", "\n\nNo se pudo confirmar la solicitud. Consulta el comprobante antes de reintentar."),
                State::Committed(_) => "",
                State::FolderCommitted(_) => tr("\n\nThe vault confirmed the protected folder copy.", "\n\nLa bóveda confirmó la copia protegida de la carpeta."),
            });
            let _ = write!(
                message,
                "\n{}  {:032x}",
                tr("Import receipt", "Comprobante de importación"),
                u128::from_be_bytes(ticket.0)
            );
            if matches!(state, State::Pending | State::Unconfirmed) {
                buttons.push(task_button(
                    CHECK,
                    localized_wide!("Check import status", "Consultar importación"),
                ));
                check = Some(ticket);
            }
        }
    }
    if !receipt.imported.is_empty() {
        buttons.push(task_button(
            USE_FILE,
            localized_wide!("Select protected file", "Seleccionar archivo protegido"),
        ));
    }
    let heading = if receipt.stopped.is_some() {
        localized_wide!(
            "Review file import results",
            "Revisar resultados de importación"
        )
    } else if matches!(receipt.origin, Origin::Folder(Some(_))) {
        localized_wide!("Folder added to Mexasafe", "Carpeta agregada a Mexasafe")
    } else {
        localized_wide!("Files added to the vault", "Archivos agregados a la bóveda")
    };
    let choice = task_dialog(window, title(), heading, &message, &buttons, true)?;
    Ok(match choice {
        USE_FILE => {
            if let [file] = receipt.imported.as_slice() {
                Action::UseFile(file.resource)
            } else {
                let captions: Vec<_> = receipt
                    .imported
                    .iter()
                    .map(|file| {
                        format!(
                            "{} · {:032x}",
                            file.name.as_ref().map_or(
                                tr("Protected file", "Archivo protegido").to_owned(),
                                |name| name.replace('&', "&&")
                            ),
                            u128::from_be_bytes(file.resource.0),
                        )
                    })
                    .collect();
                dialogs::choose_imported_file(window, &captions)?
                    .and_then(|index| receipt.imported.get(index))
                    .map_or(Action::Close, |file| Action::UseFile(file.resource))
            }
        }
        CHECK => check.map_or(Action::Close, |ticket| {
            Action::Check(ticket, receipt.folder_source)
        }),
        _ => Action::Close,
    })
}

fn request_id() -> Result<RequestId, &'static str> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| {
        tr(
            "Could not prepare an import receipt.",
            "No se pudo preparar el comprobante de importación.",
        )
    })?;
    if bytes == [0; 16] {
        return Err(tr(
            "Could not prepare an import receipt.",
            "No se pudo preparar el comprobante de importación.",
        ));
    }
    Ok(RequestId(bytes))
}
