//! Probe actual synthetic NTFS writes with the installed companion lease token.

use std::{
    fs::OpenOptions,
    io,
    os::windows::io::{AsHandle, BorrowedHandle},
    path::Path,
};

use super::{ContainerSid, windows};

pub(crate) fn compare(token: BorrowedHandle<'_>, root: &Path) -> io::Result<String> {
    let native = |error| io::Error::other(format!("{error:?}"));
    let isolation = |error| io::Error::other(format!("{error:?}"));
    let restricted = windows::restrict_companion_writes(token).map_err(native)?;
    let package = ContainerSid::fresh().map_err(isolation)?;
    let control = package.token_for(token).map_err(isolation)?;
    let application = package
        .token_for(restricted.as_handle())
        .map_err(isolation)?;

    let probe = |token, directory: &str, name: &str| {
        let path = root.join(directory).join(name);
        let status = windows::with_impersonation(token, || {
            OpenOptions::new().write(true).create_new(true).open(&path)
        })
        .map_err(native)?;
        Ok::<_, io::Error>(match status {
            Ok(file) => {
                drop(file);
                0
            }
            Err(error) => error.raw_os_error().ok_or(error)?,
        })
    };
    Ok(format!(
        "ControlOutside={};ApplicationInside={};ApplicationOutside={}",
        probe(control.as_handle(), "fixed-outside", "control.txt")?,
        probe(application.as_handle(), "approved-write", "application.txt")?,
        probe(application.as_handle(), "fixed-outside", "application.txt")?,
    ))
}
