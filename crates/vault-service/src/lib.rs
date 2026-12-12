//! Service authority and platform adapters for Mexasafe.
pub mod sessions;

pub mod coordinator;
pub mod ipc;
#[cfg(any(windows, test))]
mod lifecycle_audit;

mod application_image;

#[cfg(any(windows, test))]
mod audit_health;

#[cfg(any(windows, test))]
mod installed_policy;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod isolation;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_security;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod host;

pub mod auth;

pub mod databases;
pub mod documents;
#[cfg(any(windows, test))]
pub mod domain;
pub mod managed_audit;
pub mod sharing;
