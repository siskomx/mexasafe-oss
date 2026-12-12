//! Service-created launch workspace under a pinned service-owned parent.

use std::{
    fs::{self, File},
    io::Write,
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::null_mut,
};

use vault_protocol::{
    SessionId,
    bootstrap::{CANCELLATION_FILE, CancellationRecord, LAUNCH_FILE, LaunchRecord},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    },
};

use super::{Error, last_error, local_path};
use crate::windows_security::{
    Descriptor, open_checked_directory, open_service_directory, pin_fixed_ancestors,
};

pub(super) struct Workspace {
    pub path: PathBuf,
    pub owner: String,
    pub(super) user: String,
    pub(super) container: Option<String>,
    pub(super) nonce: [u8; 16],
    carries_bootstrap: bool,
    carries_cancellation: bool,
    directory: Option<File>,
    _parent: File,
    _ancestors: Vec<File>,
}

impl Workspace {
    pub fn create(
        parent: &Path,
        owner: String,
        user: String,
        container: Option<String>,
    ) -> Result<Self, Error> {
        // A service running as the editor's user cannot protect this channel.
        if owner == user || user == "S-1-5-18" {
            return Err(Error::UntrustedWorkspace);
        }
        let ancestors = pin_fixed_ancestors(parent).map_err(Error::Windows)?;
        let parent_handle = open_service_directory(parent, &owner).map_err(Error::Windows)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
        let path = launch_directory(parent, nonce);
        let wide = local_path(&path)?;
        let descriptor = security(
            &owner,
            &user,
            container.as_deref(),
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )?;
        let attributes = descriptor.attributes();
        // SAFETY: Windows borrows the terminated path and descriptor.
        // CreateDirectoryW fails if the randomly selected path already exists.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
            return Err(last_error());
        }
        let mut workspace = Self {
            path,
            owner,
            user,
            container,
            nonce,
            carries_bootstrap: false,
            carries_cancellation: false,
            directory: None,
            _parent: parent_handle,
            _ancestors: ancestors,
        };
        workspace.directory =
            Some(open_checked_directory(&workspace.path, &descriptor).map_err(Error::Windows)?);
        Ok(workspace)
    }

    pub fn write_bootstrap(
        &mut self,
        name: &str,
        handle: u64,
        session: SessionId,
    ) -> Result<(), Error> {
        let record = LaunchRecord::new(name, handle, session).map_err(|_| Error::InvalidInput)?;
        self.write_launch_file(LAUNCH_FILE, &record.encode())
    }

    pub fn write_cancellation(
        &mut self,
        service: u64,
        event: u64,
        session: SessionId,
    ) -> Result<(), Error> {
        let record =
            CancellationRecord::new(service, event, session).map_err(|_| Error::InvalidInput)?;
        self.write_launch_file(CANCELLATION_FILE, &record.encode())
    }

    fn write_launch_file(&mut self, name: &str, record: &[u8]) -> Result<(), Error> {
        let wide = local_path(&self.path.join(name))?;
        let descriptor = security(
            &self.owner,
            &self.user,
            self.container.as_deref(),
            FILE_GENERIC_READ,
        )?;
        let attributes = descriptor.attributes();
        // SAFETY: the path and descriptor remain live. No existing file or
        // link is replaced, and the returned handle is non-inheritable.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_ALL_ACCESS,
                0,
                &attributes,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let handle = own_file(raw)?;
        if name == LAUNCH_FILE {
            self.carries_bootstrap = true;
        } else {
            self.carries_cancellation = true;
        }
        verify(&descriptor, &handle)?;
        let mut file = File::from(handle);
        file.write_all(record).map_err(Error::Windows)?;
        file.sync_all().map_err(Error::Windows)?;
        Ok(())
    }
}

pub(super) fn pin_launch_directory(
    parent: &Path,
    owner: &str,
    user: &str,
    nonce: [u8; 16],
    container: Option<&str>,
) -> Result<(PathBuf, Vec<File>), Error> {
    let mut pins = pin_fixed_ancestors(parent).map_err(Error::Windows)?;
    pins.push(open_service_directory(parent, owner).map_err(Error::Windows)?);
    let path = launch_directory(parent, nonce);
    let descriptor = security(
        owner,
        user,
        container,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
    )?;
    pins.push(open_checked_directory(&path, &descriptor).map_err(Error::Windows)?);
    Ok((path, pins))
}

fn launch_directory(parent: &Path, nonce: [u8; 16]) -> PathBuf {
    parent.join(format!("launch-{:032x}", u128::from_le_bytes(nonce)))
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.carries_bootstrap {
            let _ = fs::remove_file(self.path.join(LAUNCH_FILE));
        }
        if self.carries_cancellation {
            let _ = fs::remove_file(self.path.join(CANCELLATION_FILE));
        }
        drop(self.directory.take());
        let _ = fs::remove_dir(&self.path);
    }
}

fn security(
    owner: &str,
    user: &str,
    container: Option<&str>,
    read: u32,
) -> Result<Descriptor, Error> {
    // All strings come from validated native SIDs. Read-only client ACEs
    // omit all write, delete and write-DACL/owner bits.
    let system = if owner == "S-1-5-18" {
        String::new()
    } else {
        format!("(A;;{FILE_ALL_ACCESS:#010x};;;SY)")
    };
    let container = container.map_or_else(String::new, |sid| format!("(A;;{read:#010x};;;{sid})"));
    Descriptor::parse(&format!(
        "O:{owner}D:P(A;;{FILE_ALL_ACCESS:#010x};;;{owner}){system}(A;;{read:#010x};;;{user}){container}"
    )).map_err(Error::Windows)
}

fn verify(descriptor: &Descriptor, handle: &OwnedHandle) -> Result<(), Error> {
    if descriptor
        .matches_kernel_object(handle.as_handle())
        .map_err(Error::Windows)?
    {
        Ok(())
    } else {
        Err(Error::UntrustedWorkspace)
    }
}

fn own_file(raw: HANDLE) -> Result<OwnedHandle, Error> {
    if raw == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: a successful CreateFileW gives a uniquely owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::windows;
    use vault_protocol::bootstrap::PIPE_PREFIX;

    #[test]
    fn protected_workspace_carries_one_complete_bootstrap_record() {
        use crate::windows_security::create_service_directory;

        let owner = windows::service_user_sid().unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let parent = std::env::temp_dir().join(format!(
            "mexasafe-workspace-test-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        drop(create_service_directory(&parent, &owner).unwrap());
        let mut workspace = Workspace::create(
            &parent,
            owner,
            "S-1-5-32-545".to_string(),
            Some("S-1-15-2-1".to_string()),
        )
        .unwrap();
        let displaced = parent.with_extension("moved");
        assert!(fs::rename(&parent, &displaced).is_err());
        let name = format!("{PIPE_PREFIX}0123456789abcdef0123456789abcdef");
        workspace
            .write_bootstrap(&name, 120, SessionId([12; 16]))
            .unwrap();
        assert!(
            workspace
                .write_bootstrap(&name, 124, SessionId([13; 16]))
                .is_err()
        );
        let path = workspace.path.clone();
        let bytes = fs::read(path.join(LAUNCH_FILE)).unwrap();
        let parsed = LaunchRecord::decode(&bytes).unwrap();
        assert_eq!(parsed.pipe_name(), name);
        assert_eq!(parsed.service_handle(), 120);
        drop(workspace);
        assert!(!path.exists());
        fs::rename(parent, &displaced).unwrap();
        fs::remove_dir(displaced).unwrap();
    }
}
