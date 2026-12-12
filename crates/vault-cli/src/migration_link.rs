//! Publish Explorer links to protected vault scopes.

use std::path::PathBuf;
use vault_protocol::{ProfileId, ResourceId, VaultId};

#[derive(Debug, Eq, PartialEq)]
pub struct Shortcut {
    pub path: PathBuf,
    pub profile: Option<ProfileId>,
    pub anchor: Option<ResourceId>,
}

pub fn valid_shortcut_path(path: &str) -> bool {
    vault_protocol::broker::import::valid_source_path(path)
        && path.rsplit_once('\\').is_some_and(|(_, name)| {
            vault_protocol::broker::export::valid_windows_file_name(name)
                && has_shortcut_extension(name)
        })
}

fn has_shortcut_extension(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("lnk"))
}

pub fn shortcut_file_name(name: &str) -> Option<String> {
    let valid_name = vault_protocol::broker::export::valid_windows_file_name;
    if !valid_name(name) {
        return None;
    }
    let name = if has_shortcut_extension(name) {
        name.to_owned()
    } else {
        format!("{name}.lnk")
    };
    valid_name(&name).then_some(name)
}

#[cfg(any(windows, test))]
impl Shortcut {
    fn arguments(&self, vault: VaultId, collection: [u8; 16]) -> String {
        use std::fmt::Write;

        let mut arguments = format!(
            "--migrated-folder-open {:032x}",
            u128::from_be_bytes(vault.0)
        );
        if let Some(profile) = self.profile {
            write!(
                arguments,
                " --profile {:032x}",
                u128::from_be_bytes(profile.0)
            )
            .expect("formatting shortcut arguments into a String");
        }
        write!(arguments, " {:032x}", u128::from_be_bytes(collection))
            .expect("formatting shortcut arguments into a String");
        if let Some(anchor) = self.anchor {
            write!(
                arguments,
                " --anchor {:032x}",
                u128::from_be_bytes(anchor.0)
            )
            .expect("formatting shortcut arguments into a String");
        }
        arguments
    }
}

#[cfg(any(windows, test))]
fn file_arguments(vault: VaultId, resource: ResourceId) -> String {
    format!(
        "--protected-file {:032x} {:032x}",
        u128::from_be_bytes(vault.0),
        u128::from_be_bytes(resource.0),
    )
}

#[cfg(test)]
#[test]
fn protected_file_shortcut_targets_only_vault_and_file() {
    assert_eq!(
        file_arguments(VaultId([1; 16]), ResourceId([2; 16])),
        format!("--protected-file {} {}", "01".repeat(16), "02".repeat(16)),
    );
}

#[cfg(test)]
#[test]
fn generated_shortcut_arguments_use_the_desktop_argument_order() {
    let shortcut = Shortcut {
        path: PathBuf::from(r"D:\Protected Folder.lnk"),
        profile: Some(ProfileId([3; 16])),
        anchor: Some(ResourceId([4; 16])),
    };
    assert_eq!(
        shortcut.arguments(VaultId([1; 16]), [2; 16]),
        format!(
            "--migrated-folder-open {} --profile {} {} --anchor {}",
            "01".repeat(16),
            "03".repeat(16),
            "02".repeat(16),
            "04".repeat(16)
        ),
    );
}

#[cfg(windows)]
pub use native::{
    open_explorer_vault, open_original_folder, publish, reveal, write_protected_file,
    write_published, write_vault_folder,
};

#[cfg(all(windows, test))]
#[test]
#[ignore = "opens the registered Mexasafe namespace in the signed-in desktop"]
fn open_registered_explorer_namespace() {
    open_explorer_vault(None).expect("the installed Mexasafe namespace should open");
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "opens an explicitly staged original-source directory in the signed-in desktop"]
fn open_original_source_folder_in_explorer() {
    let source = std::env::var("MEXASAFE_TEST_ORIGINAL_FOLDER").expect("disposable folder path");
    open_original_folder(&source).expect("the disposable source folder should open");
}

#[cfg(not(windows))]
pub use publish as write_published;

#[cfg(not(windows))]
pub fn publish(
    _vault: VaultId,
    _collection: [u8; 16],
    _shortcut: &Shortcut,
) -> Result<(), &'static str> {
    Err("Migration shortcuts require the installed Mexasafe Windows service.")
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::{
        ffi::OsStr,
        fs::{self, File, OpenOptions},
        io::{self, Write},
        mem::{ManuallyDrop, offset_of, size_of},
        os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
        path::{Component, Path, PathBuf, Prefix},
        process::Command,
        ptr::{addr_of_mut, copy_nonoverlapping},
        time::{Duration, Instant},
    };

    use super::Shortcut;
    use crate::local_volume::{local_dos_path, local_volume_path};
    use crate::setup_requests::{check_folder_view, inspect_state};
    use vault_protocol::{
        ResourceId, SessionId, VaultId,
        broker::{
            import::{Kind, State},
            profiles,
        },
    };
    use windows::{
        Win32::{
            System::{
                Com::{
                    CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
                    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize,
                    IPersistStream, IServiceProvider, STREAM_SEEK_END, STREAM_SEEK_SET,
                },
                Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_I4},
            },
            UI::Shell::{
                Common::ITEMIDLIST, IFolderView, ILCombine, ILCreateFromPathW, ILFree, ILIsEqual,
                IPersistFolder2, IShellBrowser, IShellLinkW, IShellWindows, SBSP_ABSOLUTE,
                SBSP_SAMEBROWSER, SHCreateMemStream, SHGetNameFromIDList,
                SHOpenFolderAndSelectItems, SID_STopLevelBrowser, SIGDN_PARENTRELATIVEPARSING,
                ShellLink, ShellWindows,
            },
        },
        core::{Interface, PCWSTR},
    };
    use windows_sys::Win32::{
        Foundation::GENERIC_WRITE,
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
            FileRenameInfo, SetFileInformationByHandle,
        },
        System::SystemInformation::GetSystemWindowsDirectoryW,
        UI::{
            Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    };

    /// Open the installer-registered namespace under the caller's Windows sign-in.
    pub fn open_explorer_vault(scope: Option<SessionId>) -> Result<(), &'static str> {
        const OPEN_FAILED: &str = "File Explorer could not open the Mexasafe folder. Check the installed Explorer integration.";
        // SAFETY: this worker owns the COM apartment. Navigation uses the
        // browser registered for the new window under the current sign-in.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED)
                .ok()
                .map_err(|_| "File Explorer could not be initialized.")?;
            let _apartment = Apartment;
            let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)
                .map_err(|_| "File Explorer could not be located.")?;
            let existing: Vec<_> = file_browsers(&windows)
                .filter_map(|browser| browser.GetWindow().ok())
                .collect();
            open_new_mexasafe_window().map_err(|_| OPEN_FAILED)?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Some((browser, root)) = file_browsers(&windows).find_map(|browser| {
                    let hwnd = browser.GetWindow().ok()?;
                    if existing.contains(&hwnd) {
                        return None;
                    }
                    let root = current_folder(&browser)?;
                    let name = SHGetNameFromIDList(root.0, SIGDN_PARENTRELATIVEPARSING).ok()?;
                    let is_mexasafe = name.to_string().is_ok_and(|name| {
                        name.eq_ignore_ascii_case("::{B3388149-0DA0-4680-BA45-FD97E6E14977}")
                    });
                    CoTaskMemFree(Some(name.0.cast()));
                    is_mexasafe.then_some((browser, root))
                }) {
                    let Some(scope) = scope else {
                        return Ok(());
                    };
                    // ADR 0770: item kind 4 contains only the session routing ID.
                    #[repr(align(2))]
                    struct ScopedItem([u8; 69]);
                    let mut child = ScopedItem([0; 69]);
                    child.0[..3].copy_from_slice(&[67, 0, 4]);
                    child.0[3..19].copy_from_slice(&scope.0);
                    let target = ShellItem(ILCombine(Some(root.0), Some(child.0.as_ptr().cast())));
                    if target.0.is_null() {
                        return Err(OPEN_FAILED);
                    }
                    browser
                        .BrowseObject(target.0, SBSP_ABSOLUTE | SBSP_SAMEBROWSER)
                        .map_err(|_error| {
                            #[cfg(test)]
                            eprintln!("Scoped Explorer navigation: {_error}");
                            "File Explorer could not navigate to this protected folder."
                        })?;
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < deadline {
                        if current_folder(&browser)
                            .is_some_and(|current| ILIsEqual(target.0, current.0).as_bool())
                        {
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    return Err("File Explorer did not reach this protected folder.");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err("The Mexasafe root did not become available in File Explorer.")
        }
    }

    struct ShellItem(*mut ITEMIDLIST);

    impl Drop for ShellItem {
        fn drop(&mut self) {
            // SAFETY: both Shell PIDL allocation APIs used here pair with ILFree.
            unsafe { ILFree(Some(self.0)) };
        }
    }

    fn open_new_mexasafe_window() -> io::Result<()> {
        let mut path = [0u16; 260];
        // SAFETY: the buffer is writable for the supplied character count.
        let length = unsafe { GetSystemWindowsDirectoryW(path.as_mut_ptr(), path.len() as u32) };
        if length == 0 || length as usize >= path.len() {
            return Err(io::Error::other(
                "The Windows directory could not be located.",
            ));
        }
        use std::os::windows::ffi::OsStringExt;
        let explorer = PathBuf::from(std::ffi::OsString::from_wide(&path[..length as usize]))
            .join("explorer.exe");
        Command::new(explorer)
            .arg("/separate,shell:::{B3388149-0DA0-4680-BA45-FD97E6E14977}")
            .spawn()?;
        Ok(())
    }

    fn file_browsers(windows: &IShellWindows) -> impl Iterator<Item = IShellBrowser> + '_ {
        // SAFETY: callers initialize COM on this worker before querying Shell windows.
        unsafe {
            (0..windows.Count().unwrap_or(0)).filter_map(|index| {
                let index = VARIANT {
                    Anonymous: VARIANT_0 {
                        Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                            vt: VT_I4,
                            Anonymous: VARIANT_0_0_0 { lVal: index },
                            ..Default::default()
                        }),
                    },
                };
                let services = windows.Item(&index).ok()?.cast::<IServiceProvider>().ok()?;
                services.QueryService(&SID_STopLevelBrowser).ok()
            })
        }
    }

    fn current_folder(browser: &IShellBrowser) -> Option<ShellItem> {
        // SAFETY: the browser belongs to this COM apartment. Shell allocates
        // the current-folder PIDL and ShellItem frees it after the comparison.
        unsafe {
            let view = browser
                .QueryActiveShellView()
                .ok()?
                .cast::<IFolderView>()
                .ok()?;
            let folder: IPersistFolder2 = view.GetFolder().ok()?;
            let current = folder.GetCurFolder().ok()?;
            (!current.is_null()).then_some(ShellItem(current))
        }
    }

    pub fn publish(
        vault: VaultId,
        collection: [u8; 16],
        shortcut: &Shortcut,
    ) -> Result<(), &'static str> {
        let state = inspect_state(Kind::Folder, vault, collection)?;
        if !matches!(state, State::Committed(_)) {
            return Err("The service has no published migration receipt for this collection.");
        }
        write_published(vault, collection, shortcut)
    }

    /// The caller must have a committed response for this vault and collection.
    pub fn write_published(
        vault: VaultId,
        collection: [u8; 16],
        shortcut: &Shortcut,
    ) -> Result<(), &'static str> {
        check_path(&shortcut.path)?;
        check_folder_view(vault, collection, shortcut.profile, shortcut.anchor)?;
        write_scope(&shortcut.path, &shortcut.arguments(vault, collection))
    }

    pub fn write_protected_file(
        vault: VaultId,
        resource: ResourceId,
        path: &Path,
    ) -> Result<(), &'static str> {
        check_path(path)?;
        // A successful reply confirms view permission for this resource.
        // The link can be useful before any reader profile is available.
        crate::request_profiles(profiles::Request {
            vault,
            resource,
            after: None,
        })?;
        write_scope(path, &super::file_arguments(vault, resource))
    }

    pub fn write_vault_folder(vault: VaultId, path: &Path) -> Result<(), &'static str> {
        check_path(path)?;
        write_scope(
            path,
            &format!("--mexasafe-folder {:032x}", u128::from_be_bytes(vault.0)),
        )
    }

    fn check_path(path: &Path) -> Result<(), &'static str> {
        if !path.to_str().is_some_and(super::valid_shortcut_path) {
            return Err("Choose an absolute local path ending in .lnk.");
        }
        Ok(())
    }

    fn write_scope(path: &Path, arguments: &str) -> Result<(), &'static str> {
        let desktop = vault_protocol::windows::installed_desktop_path()
            .map_err(|_| "Could not find the installed Mexasafe desktop.")?;
        if !fs::symlink_metadata(&desktop).is_ok_and(|metadata| metadata.file_type().is_file()) {
            return Err("Could not find the installed Mexasafe desktop.");
        }
        let bytes = shell_link(&desktop, arguments)
            .map_err(|_| "Windows could not prepare the protected shortcut.")?;
        write_new_shortcut(path, &bytes)
            .map_err(|_| "Choose a new shortcut path in a folder you can write to.")
    }

    struct Apartment;

    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: Balances successful initialization on this thread.
            unsafe { CoUninitialize() }
        }
    }

    fn shell_link(desktop: &Path, arguments: &str) -> windows::core::Result<Vec<u8>> {
        let target = wide(desktop.as_os_str());
        let arguments = wide(OsStr::new(arguments));
        // SAFETY: The CLI owns this thread. The apartment outlives all COM
        // objects, and the terminated buffers outlive the synchronous calls.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
            let _apartment = Apartment;
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(PCWSTR(target.as_ptr()))?;
            link.SetArguments(PCWSTR(arguments.as_ptr()))?;
            let stream = SHCreateMemStream(None)
                .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
            link.cast::<IPersistStream>()?.Save(&stream, true)?;
            let mut size = 0;
            stream.Seek(0, STREAM_SEEK_END, Some(&mut size))?;
            if !(1..=65_536).contains(&size) {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            stream.Seek(0, STREAM_SEEK_SET, None)?;
            let mut bytes = vec![0; size as usize];
            let mut read = 0;
            stream
                .Read(bytes.as_mut_ptr().cast(), size as u32, Some(&mut read))
                .ok()?;
            if u64::from(read) != size {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            Ok(bytes)
        }
    }

    /// Open the containing Explorer folder and select the shell link.
    pub fn reveal(path: &Path) -> Result<(), &'static str> {
        fn select(path: &Path) -> windows::core::Result<()> {
            let (parent, _pins) = pin_shortcut_parent(path)?;
            let name = path
                .file_name()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let file = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(parent.join(name))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
            }
            let path = local_dos_path(&file)?;
            let path = wide(path.as_os_str());
            // SAFETY: COM is initialized on this thread. The terminated path
            // and its pinned file name remain live through the Shell call.
            // Explorer selects the item. The shortcut is never invoked here.
            unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
                let _apartment = Apartment;
                let item = ILCreateFromPathW(PCWSTR(path.as_ptr()));
                if item.is_null() {
                    return Err(io::Error::from(io::ErrorKind::NotFound).into());
                }
                let result = SHOpenFolderAndSelectItems(item, None, 0);
                ILFree(Some(item));
                result
            }
        }
        if !path.to_str().is_some_and(super::valid_shortcut_path) {
            return Err("The shortcut path is invalid.");
        }
        select(path).map_err(
            |_| "Explorer could not select the shortcut. Open its folder using the displayed path.",
        )
    }

    fn pin_shortcut_parent(path: &Path) -> io::Result<(PathBuf, Vec<File>)> {
        pin_directory_tree(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
    }

    fn pin_directory_tree(path: &Path) -> io::Result<(PathBuf, Vec<File>)> {
        let parent = path.canonicalize()?;
        if !matches!(parent.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut ancestors: Vec<_> = parent.ancestors().collect();
        let root = pin_directory(ancestors.pop().ok_or(io::ErrorKind::InvalidInput)?)?;
        let mut parent = local_volume_path(&root)?;
        let mut pins = vec![root];
        for directory in ancestors.into_iter().rev() {
            parent.push(directory.file_name().ok_or(io::ErrorKind::InvalidInput)?);
            pins.push(pin_directory(&parent)?);
        }
        Ok((parent, pins))
    }

    /// Open the reviewed source directory as a regular local Explorer folder.
    pub fn open_original_folder(path: &str) -> Result<(), &'static str> {
        const FAILED: &str = "Could not open the reviewed source folder in File Explorer.";
        if !vault_protocol::broker::import::valid_source_path(path) {
            return Err(FAILED);
        }
        let (_, pins) = pin_directory_tree(Path::new(path)).map_err(|_| FAILED)?;
        let directory = local_dos_path(pins.last().ok_or(FAILED)?).map_err(|_| FAILED)?;
        let original = path.trim_end_matches('\\');
        if !directory
            .to_str()
            .is_some_and(|found| found.trim_end_matches('\\').eq_ignore_ascii_case(original))
        {
            return Err(FAILED);
        }
        let shell_path = wide(directory.as_os_str());
        // SAFETY: The live directory pins and terminated path outlive this
        // call. The Shell target is a directory on the validated local drive.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED)
                .ok()
                .map_err(|_| FAILED)?;
            let _apartment = Apartment;
            let mut request = SHELLEXECUTEINFOW {
                cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC,
                lpVerb: windows::core::w!("open").as_ptr(),
                lpFile: shell_path.as_ptr(),
                nShow: SW_SHOWNORMAL,
                ..Default::default()
            };
            if ShellExecuteExW(&mut request) == 0 {
                return Err(FAILED);
            }
        }
        Ok(())
    }

    fn write_new_shortcut(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let (parent, _pins) = pin_shortcut_parent(path)?;
        let destination = parent.join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?);
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let staging = parent.join(format!(
            ".mexasafe-shortcut-{:032x}.tmp",
            u128::from_be_bytes(nonce)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(0)
            .open(&staging)?;
        let result = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| rename_shortcut(&file, &destination));
        if result.is_err() {
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: The exclusive stage remains open with DELETE access.
            // Mark its exact handle for deletion even if its original name changes.
            unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const disposition).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            };
        }
        result
    }

    fn pin_directory(path: &Path) -> io::Result<File> {
        let directory = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(directory)
    }

    fn rename_shortcut(file: &File, destination: &Path) -> io::Result<()> {
        let name = wide(destination.as_os_str());
        let byte_count = (name.len() - 1) * size_of::<u16>();
        let name_offset = offset_of!(FILE_RENAME_INFO, FileName);
        let length =
            (name_offset + name.len() * size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
        let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: The aligned buffer includes the fixed Windows fields and
        // the terminated name. Zero flags forbid replacement. The handle
        // identifies the staged file independently of its pathname.
        let renamed = unsafe {
            addr_of_mut!((*info).FileNameLength).write(byte_count as u32);
            copy_nonoverlapping(
                name.as_ptr(),
                info.cast::<u8>().add(name_offset).cast::<u16>(),
                name.len(),
            );
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                info.cast(),
                length as u32,
            )
        };
        if renamed == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain([0]).collect()
    }

    #[cfg(test)]
    #[test]
    fn shell_link_publication_refuses_to_replace_an_existing_file() {
        let desktop = std::env::current_exe().unwrap();
        let bytes = shell_link(&desktop, "--migrated-folder-open test").unwrap();
        assert_eq!(bytes[..4], 76u32.to_le_bytes());
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let directory =
            std::env::temp_dir().join(format!("mexasafe-{:032x}", u128::from_be_bytes(nonce)));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("Protected folder.lnk");
        let initial = write_new_shortcut(&path, &bytes);
        let duplicate = write_new_shortcut(&path, b"changed");
        let actual = fs::read(&path);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&directory).unwrap();
        assert!(initial.is_ok());
        assert!(duplicate.is_err());
        assert_eq!(actual.unwrap(), bytes);
    }
}
