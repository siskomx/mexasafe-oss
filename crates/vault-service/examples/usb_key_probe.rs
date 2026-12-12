//! Interactive development fixture for attestation and PRF confirmation.

#[cfg(windows)]
#[allow(unsafe_code)]
fn main() -> Result<(), String> {
    use std::{num::NonZeroUsize, path::PathBuf, ptr::null_mut, time::Duration};
    use vault_core::policy::PrincipalId;
    use vault_protocol::VaultId;
    use vault_service::auth::{
        registration::Request,
        windows::{
            Cancellation,
            attestation::{TrustedModel, verify_packed_attestation},
            request_usb_assertion, request_usb_registration,
        },
    };
    use windows_sys::{
        Win32::UI::WindowsAndMessaging::{
            CW_USEDEFAULT, CreateWindowExW, DestroyWindow, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
        },
        core::w,
    };

    let mut args = std::env::args_os().skip(1);
    let model = args
        .next()
        .and_then(|model| model.into_string().ok())
        .filter(|model| model.len() == 32)
        .and_then(|model| u128::from_str_radix(&model, 16).ok())
        .filter(|model| *model != 0)
        .ok_or(
            "Supply a model AAGUID (32 hexadecimal digits), approved DER roots, and optional --intermediate DER paths.",
        )?;
    let mut roots = Vec::new();
    let mut intermediates = Vec::new();
    while let Some(arg) = args.next() {
        let intermediate = arg == "--intermediate";
        let path = PathBuf::from(if intermediate {
            args.next()
                .ok_or("Supply a DER file after --intermediate.")?
        } else {
            arg
        });
        let der = std::fs::read(&path)
            .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
        if intermediate {
            intermediates.push(der);
        } else {
            roots.push((path, der));
        }
    }
    if roots.is_empty() {
        return Err("Supply an approved public attestation root in DER form.".into());
    }
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge).map_err(|error| error.to_string())?;
    let request = Request::new(
        "pilot.mexasafe.test",
        PrincipalId([1; 16]),
        "Disposable pilot",
        challenge,
    )
    .map_err(|error| format!("Could not prepare registration: {error:?}"))?;

    // This fixture can reproduce the approval worker's window-handle restriction
    // without a vault, service connection, or AppContainer token.
    let _job = if std::env::var_os("MEXASAFE_PROBE_JOB_UI").is_some() {
        use std::{
            mem::size_of,
            os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        };
        use windows_sys::Win32::System::{
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_UILIMIT_HANDLES,
                JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
                JOBOBJECT_BASIC_UI_RESTRICTIONS, JobObjectBasicUIRestrictions,
                SetInformationJobObject,
            },
            Threading::GetCurrentProcess,
        };
        // SAFETY: The unnamed job is process-local and the current process is live.
        let job = unsafe {
            let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if raw.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            if AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            };
            if SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicUIRestrictions,
                (&raw const restrictions).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
            job
        };
        Some(job)
    } else {
        None
    };

    // SAFETY: Both names are terminated, Windows owns the built-in STATIC class,
    // and this thread keeps the window live until both WebAuthn calls return.
    let window = unsafe {
        CreateWindowExW(
            0,
            w!("STATIC"),
            w!("Mexasafe USB key pilot"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            420,
            160,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    let owner = NonZeroUsize::new(window as usize).ok_or("Could not open the test window.")?;
    let result = (|| {
        let timeout = Duration::from_secs(90);
        println!("Waiting for Windows security-key registration.");
        let cancel =
            Cancellation::new().map_err(|error| format!("Could not start capture: {error:?}"))?;
        let capture = request_usb_registration(owner, &request, timeout, &cancel)
            .map_err(|error| format!("Windows USB registration failed: {error:?}"))?;
        let (path, attestation) = roots
            .iter()
            .find_map(|(path, der)| {
                let root = TrustedModel {
                    aaguid: model.to_be_bytes(),
                    root_der: der,
                    intermediates: &intermediates,
                };
                match verify_packed_attestation(&request, &capture, &root) {
                    Ok(attestation) => Some((path, attestation)),
                    Err(error) => {
                        eprintln!("Attestation failed with {}: {error:?}", path.display());
                        None
                    }
                }
            })
            .ok_or(
                "The captured attestation did not verify under an approved root for this model.",
            )?;
        println!("Verified model attestation under {}.", path.display());
        let pending = attestation
            .begin_enrollment(VaultId([2; 16]))
            .map_err(|error| format!("Could not prepare confirmation: {error:?}"))?;
        let cancel = Cancellation::new()
            .map_err(|error| format!("Could not start confirmation: {error:?}"))?;
        println!("Waiting for a second touch to verify the assertion and PRF output.");
        let assertion = request_usb_assertion(owner, pending.request(), timeout, &cancel)
            .map_err(|error| format!("Windows USB assertion failed: {error:?}"))?;
        pending
            .confirm(assertion)
            .map_err(|error| format!("USB proof did not verify: {error:?}"))?;
        println!(
            "Verified a fresh USB assertion and PRF confirmation. No vault enrollment was saved."
        );
        Ok(())
    })();
    // SAFETY: This is the window created by this thread above.
    unsafe { DestroyWindow(window) };
    result
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The USB key pilot requires Windows WebAuthn.");
}
