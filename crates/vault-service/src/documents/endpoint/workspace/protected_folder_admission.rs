//! Program admission decisions for an approved protected-folder policy snapshot.

use std::{collections::BTreeMap, io, path::Path, time::Instant};

use vault_protocol::broker::protected_session::ProgramName;

use crate::installed_policy::ProtectedFolderProgram;

const MAX_CACHED_PROCESSES: usize = 1024;

// The protected-folder mount and policy activation are pending. Existing
// workspaces continue to use their own admission, independent of these rows.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct ProgramAdmission {
    programs: BTreeMap<String, ProtectedFolderProgram>,
    decisions: BTreeMap<(u32, u64), (String, bool)>,
    /// The last refusal, so the desktop can say why a program could not open a file.
    blocked: Option<Blocked>,
}

#[derive(Clone, Copy)]
pub(crate) struct Blocked {
    pub(crate) program: ProgramName,
    pub(crate) updated: bool,
    at: Instant,
}

#[cfg_attr(not(test), allow(dead_code))]
impl ProgramAdmission {
    pub(crate) fn new(approved_programs: BTreeMap<String, ProtectedFolderProgram>) -> Self {
        Self {
            programs: approved_programs,
            decisions: BTreeMap::new(),
            blocked: None,
        }
    }

    pub(super) fn recently_blocked(&self) -> Option<Blocked> {
        self.blocked
            .filter(|blocked| blocked.at.elapsed().as_secs() < 5)
    }

    fn note_blocked(&mut self, path: &str, updated: bool) {
        let name = path.rsplit('\\').next().unwrap_or(path);
        self.blocked = ProgramName::new(name).map(|program| Blocked {
            program,
            updated,
            at: Instant::now(),
        });
    }

    /// The provider must authenticate the requester and hold the live process
    /// object even on cache hits. The signer verifier must bind the verified
    /// executable to that same process before returning the trusted leaf's
    /// SHA-256 fingerprint.
    pub(super) fn allows(
        &mut self,
        pid: u32,
        created: u64,
        request_arrival: u64,
        image_path: &str,
        verified_signer: impl FnOnce(&Path) -> io::Result<Option<[u8; 32]>>,
    ) -> bool {
        if pid == 0 || created == 0 || created >= request_arrival {
            return false;
        }
        let path = image_path.to_ascii_lowercase();
        let Some(program) = self.programs.get(&path) else {
            self.note_blocked(image_path, false);
            return false;
        };
        let key = (pid, created);
        if let Some((observed_path, allowed)) = self.decisions.get(&key) {
            let allowed = *observed_path == path && *allowed;
            if !allowed {
                self.note_blocked(image_path, true);
            }
            return allowed;
        }
        let Ok(signer) = verified_signer(&program.path) else {
            return false;
        };
        let allowed = signer == Some(program.signer_sha256);
        if self.decisions.len() == MAX_CACHED_PROCESSES {
            self.decisions.clear();
        }
        self.decisions.insert(key, (path, allowed));
        if !allowed {
            self.note_blocked(image_path, true);
        }
        allowed
    }

    /// Call only after validating the handle against the active unlocked
    /// mount. The context must carry delete authority from an admitted open.
    /// A supplied PID always requires a fresh origin check.
    pub(super) fn allows_handle_mutation(
        pid: u32,
        admitted_delete_access: bool,
        check_origin: impl FnOnce(u32) -> bool,
    ) -> bool {
        admitted_delete_access && (pid == 0 || check_origin(pid))
    }
}

#[cfg(windows)]
#[cfg_attr(not(test), allow(dead_code))]
impl ProgramAdmission {
    /// The caller supplies the origin WinFsp gave for this operation and the
    /// sign-in of the unlocked mount.
    pub(super) fn allows_windows_process(
        &mut self,
        pid: u32,
        arrival: u64,
        effective_token: std::os::windows::io::BorrowedHandle<'_>,
        owner: &crate::ipc::windows::NativeLogon,
        operator: Option<&crate::ipc::windows::LaunchIdentity>,
    ) -> bool {
        owner
            .matches_request_token(effective_token)
            .unwrap_or(false)
            && self
                .check_windows_process(pid, arrival, owner, operator)
                .unwrap_or(false)
    }

    #[allow(unsafe_code)]
    fn check_windows_process(
        &mut self,
        pid: u32,
        arrival: u64,
        owner: &crate::ipc::windows::NativeLogon,
        operator: Option<&crate::ipc::windows::LaunchIdentity>,
    ) -> io::Result<bool> {
        use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};

        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            QueryFullProcessImageNameW,
        };

        use crate::{
            ipc::windows::{NativeLogon, require_live},
            isolation::windows::companion::jobs::process_timestamps,
            windows_security::pin_application_image,
        };

        if pid == 0 {
            return Ok(false);
        }
        let open = || {
            // SAFETY: OpenProcess returns a non-inheritable handle or null.
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: this call takes ownership of the newly opened process handle.
            let process = unsafe { OwnedHandle::from_raw_handle(handle) };
            if !NativeLogon::for_process(process.as_handle()).is_ok_and(|logon| logon == *owner) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(process)
        };
        let process = match operator {
            Some(operator) => operator
                .with_operator(open)
                .map_err(|_| io::ErrorKind::PermissionDenied)??,
            None => open()?,
        };
        let (created, exited) = process_timestamps(process.as_handle())?;
        if exited != 0 || created == 0 || created >= arrival {
            return Ok(false);
        }
        let mut path = vec![0; 32_768];
        let mut length = path.len() as u32;
        // SAFETY: the live process and writable UTF-16 buffer remain valid.
        if unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let image_path = String::from_utf16(
            path.get(..length as usize)
                .ok_or(io::ErrorKind::InvalidData)?,
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
        let allowed = self.allows(pid, created, arrival, &image_path, |approved_path| {
            let image = pin_application_image(approved_path, None)?;
            let directory = approved_path.parent().ok_or(io::ErrorKind::InvalidData)?;
            // A process may predate the pin. Verify that ordinary users cannot
            // substitute the file or an ancestor at its reported native path.
            image.require_protected_installation(directory)?;
            if !image.matches_process(process.as_handle())? {
                return Ok(None);
            }
            image.authenticode_signer()
        });
        Ok(allowed && require_live(process.as_raw_handle()).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORD: &str = r"C:\Program Files\Office\WINWORD.EXE";
    const SIGNER: [u8; 32] = [42; 32];

    fn admission() -> ProgramAdmission {
        ProgramAdmission::new(BTreeMap::from([(
            WORD.to_ascii_lowercase(),
            ProtectedFolderProgram {
                path: WORD.into(),
                signer_sha256: SIGNER,
            },
        )]))
    }

    #[test]
    fn requires_the_configured_path_and_signer() {
        let mut admission = admission();
        assert!(
            admission.allows(10, 1, 2, &WORD.to_ascii_lowercase(), |path| {
                assert_eq!(path, Path::new(WORD));
                Ok(Some(SIGNER))
            })
        );
        assert!(!admission.allows(11, 1, 2, WORD, |_| Ok(Some([1; 32]))));
        assert!(!admission.allows(12, 1, 2, r"C:\Temp\WINWORD.EXE", |_| {
            panic!("an executable at a different path cannot use this signer pin")
        }));
    }

    #[test]
    fn a_refusal_names_the_program_and_tells_an_update_from_a_stranger() {
        let seen = |admission: &ProgramAdmission| {
            admission
                .recently_blocked()
                .map(|blocked| (blocked.program.as_str().to_owned(), blocked.updated))
        };
        let mut admission = admission();
        assert!(admission.allows(10, 1, 2, WORD, |_| Ok(Some(SIGNER))));
        assert_eq!(seen(&admission), None);
        assert!(!admission.allows(11, 1, 2, r"C:\Temp\evil.exe", |_| Ok(None)));
        assert_eq!(seen(&admission), Some(("evil.exe".into(), false)));
        assert!(!admission.allows(12, 1, 2, WORD, |_| Ok(Some([1; 32]))));
        assert_eq!(seen(&admission), Some(("WINWORD.EXE".into(), true)));
    }

    #[test]
    fn cached_decision_requires_the_same_process_lifetime_and_path() {
        let mut admission = admission();
        let explorer = r"C:\Windows\explorer.exe";
        admission.programs.insert(
            explorer.to_ascii_lowercase(),
            ProtectedFolderProgram {
                path: explorer.into(),
                signer_sha256: [17; 32],
            },
        );
        assert!(admission.allows(10, 1, 2, WORD, |_| Ok(Some(SIGNER))));
        assert!(admission.allows(10, 1, 3, WORD, |_| panic!("cached approval")));
        assert!(!admission.allows(10, 1, 3, explorer, |_| panic!("inconsistent process image")));
        assert!(!admission.allows(10, 3, 4, WORD, |_| Ok(Some([1; 32]))));
        assert!(!admission.allows(10, 3, 5, WORD, |_| panic!("cached refusal")));
        assert!(!admission.allows(10, 1, 5, r"C:\Temp\WINWORD.EXE", |_| Ok(Some(SIGNER))));
    }

    #[test]
    fn missing_or_stale_identity_and_verification_errors_fail_closed() {
        let mut admission = admission();
        for (pid, created, arrival) in [(0, 1, 2), (10, 0, 2), (10, 2, 2), (10, 3, 2)] {
            assert!(!admission.allows(pid, created, arrival, WORD, |_| {
                panic!("unauthenticated process lifetime")
            }));
        }
        assert!(!admission.allows(10, 1, 2, WORD, |_| {
            Err(io::ErrorKind::PermissionDenied.into())
        }));
        assert!(admission.allows(10, 1, 3, WORD, |_| Ok(Some(SIGNER))));
    }

    #[test]
    fn mutation_requires_admitted_handle_rights_and_checks_a_supplied_pid() {
        assert!(ProgramAdmission::allows_handle_mutation(0, true, |_| {
            panic!("WinFsp supplied no caller PID")
        }));
        for pid in [0, 10] {
            assert!(!ProgramAdmission::allows_handle_mutation(
                pid,
                false,
                |_| { panic!("caller identity cannot grant missing handle rights") }
            ));
        }
        assert!(!ProgramAdmission::allows_handle_mutation(10, true, |_| {
            false
        }));
        assert!(ProgramAdmission::allows_handle_mutation(
            10,
            true,
            |pid| pid == 10
        ));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an interactive Windows sign-in with its normal Explorer shell"]
    #[allow(unsafe_code)]
    fn admits_the_signed_explorer_process_only_with_its_pinned_signer() {
        use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};

        use windows_sys::Win32::{
            Foundation::FILETIME,
            Security::TOKEN_QUERY,
            System::{
                SystemInformation::GetSystemTimePreciseAsFileTime,
                Threading::{
                    GetCurrentProcessId, OpenProcess, OpenProcessToken,
                    PROCESS_QUERY_LIMITED_INFORMATION,
                },
            },
            UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
        };

        use crate::{ipc::windows::NativeLogon, windows_security::pin_application_image};

        let path =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("explorer.exe");
        let signer = pin_application_image(&path, None)
            .unwrap()
            .authenticode_signer()
            .expect("read the embedded Explorer signature")
            .expect("Explorer has a trusted embedded signature");
        let mut pid = 0;
        let mut time = FILETIME::default();
        // SAFETY: the shell window is queried read-only, and both outputs are writable.
        unsafe {
            assert_ne!(GetWindowThreadProcessId(GetShellWindow(), &mut pid), 0);
            GetSystemTimePreciseAsFileTime(&mut time);
        }
        let arrival = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        // SAFETY: OpenProcess returns a newly owned handle when non-null.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!handle.is_null());
        let process = unsafe { OwnedHandle::from_raw_handle(handle) };
        let logon = NativeLogon::for_process(process.as_handle()).unwrap();
        let mut token_handle = std::ptr::null_mut();
        // SAFETY: the open process is live and the output is writable.
        assert_ne!(
            unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token_handle) },
            0
        );
        // SAFETY: OpenProcessToken succeeded and transferred ownership.
        let token = unsafe { OwnedHandle::from_raw_handle(token_handle) };
        let list_with = |signer_sha256| {
            ProgramAdmission::new(BTreeMap::from([(
                path.to_str().unwrap().to_ascii_lowercase(),
                ProtectedFolderProgram {
                    path: path.clone(),
                    signer_sha256,
                },
            )]))
        };
        assert!(list_with(signer).allows_windows_process(
            pid,
            arrival,
            token.as_handle(),
            &logon,
            None
        ));
        let mut different = signer;
        different[0] ^= 1;
        assert!(!list_with(different).allows_windows_process(
            pid,
            arrival,
            token.as_handle(),
            &logon,
            None,
        ));
        // SAFETY: querying the test runner's PID needs no process handle.
        let unlisted = unsafe { GetCurrentProcessId() };
        assert!(!list_with(signer).allows_windows_process(
            unlisted,
            arrival,
            token.as_handle(),
            &logon,
            None,
        ));
    }
}
