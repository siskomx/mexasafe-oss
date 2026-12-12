//! Entry point for the service-launched restricted editor process.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
mod connection;
#[cfg(windows)]
#[allow(unsafe_code)]
mod ui;

#[cfg(windows)]
fn main() -> ExitCode {
    ui::run()
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("The Mexasafe editor requires a protected launch by the Windows service.");
    ExitCode::FAILURE
}
