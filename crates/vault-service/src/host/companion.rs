//! SCM entry point for the LocalSystem companion runtime.

use std::{
    ffi::c_void,
    io,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use vault_protocol::windows::companion::SERVICE_NAME;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR},
        System::Services::{
            RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
            SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
            SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
            SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
            SetServiceStatus, StartServiceCtrlDispatcherW,
        },
    },
    core::PWSTR,
};

use crate::ipc::windows::endpoint::companion::{Listener, STOP_TIMEOUT};

static STOPPING: AtomicBool = AtomicBool::new(false);
static FAILURE: AtomicU32 = AtomicU32::new(NO_ERROR);

pub fn run() -> io::Result<()> {
    let mut name = service_name();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: SCM borrows the terminated name and sentinel-terminated table
    // only while the blocking dispatcher is running.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let code = FAILURE.load(Ordering::Acquire);
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

unsafe extern "system" fn service_main(argc: u32, _: *mut PWSTR) {
    let name = service_name();
    // SAFETY: the service name is terminated and the callback has no context.
    let status = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), null_mut()) };
    if status.is_null() {
        FAILURE.store(
            super::error_code(&io::Error::last_os_error()),
            Ordering::Release,
        );
        return;
    }
    let result = serve(status, argc);
    let code = result.as_ref().err().map_or(NO_ERROR, super::error_code);
    if let Err(error) = result {
        eprintln!("Mexasafe companion runtime: {error}");
    }
    let code = report(status, SERVICE_STOPPED, code, 0)
        .as_ref()
        .err()
        .map_or(code, super::error_code);
    FAILURE.store(code, Ordering::Release);
}

fn serve(status: SERVICE_STATUS_HANDLE, argc: u32) -> io::Result<()> {
    report(status, SERVICE_START_PENDING, NO_ERROR, 1)?;
    if argc > 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let listener = Listener::create()?;
    report(status, SERVICE_RUNNING, NO_ERROR, 0)?;
    let mut checkpoint = 0;
    listener.serve(
        || STOPPING.load(Ordering::Acquire),
        || {
            checkpoint += 1;
            let _ = report(status, SERVICE_STOP_PENDING, NO_ERROR, checkpoint);
        },
    )
}

unsafe extern "system" fn control(kind: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match kind {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOPPING.store(true, Ordering::Release);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, code: u32, checkpoint: u32) -> io::Result<()> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: match state {
            SERVICE_START_PENDING => 5_000,
            SERVICE_STOP_PENDING => STOP_TIMEOUT.as_millis() as u32,
            _ => 0,
        },
    };
    // SAFETY: the handle came from SCM and the structure stays live.
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn service_name() -> Vec<u16> {
    SERVICE_NAME.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable LocalSystem SCM companion registration"]
fn installed_companion_runtime_fixture() {
    // The broker and companion registrations can pin the same libtest executable.
    run().unwrap();
}
