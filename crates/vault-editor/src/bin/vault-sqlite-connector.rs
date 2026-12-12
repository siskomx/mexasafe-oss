//! Restricted companion for typed database record operations.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
#[path = "sqlite_connector/connection.rs"]
mod connection;
#[cfg(any(windows, test))]
#[path = "sqlite_connector/form.rs"]
mod form;
#[cfg(windows)]
#[path = "sqlite_connector/ui.rs"]
#[allow(unsafe_code)]
mod ui;

#[cfg(windows)]
fn main() -> ExitCode {
    ui::run()
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("The database connector requires a restricted Mexasafe Windows session.");
    ExitCode::FAILURE
}
