//! Scan an authorized folder through the installed broker.

use crate::setup_requests::request_id;
use vault_protocol::broker::inventory::{Blocker, BlockerCounts, Summary};

pub fn inspect(path: &str, permissions: bool) -> Result<(Summary, Option<String>), &'static str> {
    inspect_request(path, permissions, false).map_err(ScanError::message)
}

pub enum ScanError {
    Blocked(Blocker),
    BlockedWithCounts(BlockerCounts),
    Other(&'static str),
}

impl From<&'static str> for ScanError {
    fn from(message: &'static str) -> Self {
        Self::Other(message)
    }
}

impl ScanError {
    pub fn message(self) -> &'static str {
        let blocker = match self {
            Self::Blocked(blocker) => blocker,
            Self::BlockedWithCounts(_) => {
                return "The source folder needs attention. Review the blockers and scan again.";
            }
            Self::Other(message) => return message,
        };
        match blocker {
            Blocker::InUse => {
                "An item is open or locked by another process. Close the app using it and scan again."
            }
            Blocker::AccessDenied => {
                "Windows denied read access to an item. Check the folder and its permissions."
            }
            Blocker::Link => {
                "The source contains a link or other reparse point. Choose a folder containing regular files."
            }
            Blocker::Offline => {
                "An item is offline. Make the file available locally before scanning again."
            }
            Blocker::Sparse => {
                "The source contains a sparse file. Choose a folder containing regular files."
            }
            Blocker::AlternateStreams => {
                "An item has alternate data streams. Choose a source supported by the vault."
            }
            Blocker::CaseSensitive => {
                "A directory uses case-sensitive names. Choose a source supported by the vault."
            }
            Blocker::Changed => {
                "The source changed or became unavailable during the scan. Close apps writing to it and scan again."
            }
            Blocker::Unsupported => {
                "The source contains an unsupported path or file system feature. Choose a different folder."
            }
            Blocker::InventoryLimit => {
                "The folder exceeds a migration limit for file size, item count, or directory depth. Choose a smaller folder."
            }
            Blocker::ReportLimit => {
                "The permission report exceeds its 2 MiB limit. Review a smaller folder."
            }
        }
    }

    pub fn blocker_details(&self) -> Option<String> {
        let counts = match self {
            Self::Blocked(blocker) => return Some(Self::Blocked(*blocker).message().to_owned()),
            Self::BlockedWithCounts(counts) => counts,
            Self::Other(_) => return None,
        };
        let mut details = String::new();
        for (blocker, count) in counts.iter() {
            let label = match blocker {
                Blocker::InUse => "Open or locked items",
                Blocker::AccessDenied => "Items Windows would not let Mexasafe read",
                Blocker::Link => "Links or duplicate file identities",
                Blocker::Offline => "Offline items",
                Blocker::Sparse => "Sparse files",
                Blocker::AlternateStreams => "Items with alternate data streams",
                Blocker::CaseSensitive => "Case-sensitive folders",
                Blocker::Changed => "Items that changed or disappeared",
                Blocker::Unsupported => "Unsupported paths or features",
                Blocker::InventoryLimit => "Migration size, item count, or depth limit reached",
                Blocker::ReportLimit => "Permission report size limit reached",
            };
            use std::fmt::Write;
            let _ = write!(details, "{label}: {count}\r\n");
        }
        Some(details)
    }
}

pub fn inspect_detailed(
    path: &str,
    permissions: bool,
) -> Result<(Summary, Option<String>), ScanError> {
    inspect_request(path, permissions, true)
}

fn inspect_request(
    path: &str,
    permissions: bool,
    summarize_blockers: bool,
) -> Result<(Summary, Option<String>), ScanError> {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    use vault_protocol::{
        broker::{
            Refusal,
            inventory::{Request, State},
        },
        windows::{BrokerOpenError, request_machine_inventory},
    };

    let ticket = request_id()?;
    let deadline = Instant::now() + Duration::from_secs(70);
    let next_deadline = || deadline.min(Instant::now() + Duration::from_secs(3));
    let request = if summarize_blockers {
        Request::StartWithBlockers { path, permissions }
    } else if permissions {
        Request::StartReview(path)
    } else {
        Request::Start(path)
    };
    let mut reply = request_machine_inventory(ticket, request, next_deadline());
    let mut submitted = false;
    while Instant::now() < deadline {
        match reply {
            Ok(Ok(State::Ready(summary))) => {
                let report = permissions.then(|| read_report(ticket)).transpose()?;
                return Ok((summary, report));
            }
            Ok(Ok(State::Pending(id))) if id == ticket => {}
            Ok(Ok(State::Pending(_))) => return Err("The inventory ticket did not match.".into()),
            Ok(Ok(State::Blocked(blocker))) => return Err(ScanError::Blocked(blocker)),
            Ok(Ok(State::BlockedWithCounts(counts))) => {
                return Err(ScanError::BlockedWithCounts(counts));
            }
            Ok(Ok(State::Failed)) => {
                return Err(if permissions {
                    "The service could not complete the permission review. Check source access and the 2 MiB report limit."
                } else {
                    "The service could not finish scanning the selected folder."
                }.into());
            }
            Ok(Err(Refusal::Denied)) => {
                return Err("The service denied the folder inventory request.".into());
            }
            Ok(Err(Refusal::Unavailable)) if !submitted => {
                return Err("The service could not start a folder inventory scan.".into());
            }
            Err(BrokerOpenError::BeforeSubmission(_)) if !submitted => {
                return Err("Could not contact the Mexasafe service.".into());
            }
            _ => {}
        }
        submitted = true;
        thread::sleep(Duration::from_millis(250));
        reply = request_machine_inventory(request_id()?, Request::Status(ticket), next_deadline());
    }
    Err("The service did not confirm the folder inventory result.".into())
}

fn read_report(ticket: vault_protocol::RequestId) -> Result<String, &'static str> {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::inventory::ReportRequest, windows::request_machine_inventory_report,
    };

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut report = Vec::new();
    let mut expected = None;
    while Instant::now() < deadline {
        let id = request_id()?;
        let (total, chunk) = request_machine_inventory_report(
            id,
            ReportRequest {
                ticket,
                offset: report.len() as u32,
            },
            deadline.min(Instant::now() + Duration::from_secs(3)),
        )
        .ok()
        .and_then(Result::ok)
        .ok_or("The permission report is no longer available. Run the inventory again.")?;
        if expected.is_some_and(|length| total != length) {
            return Err("The permission report changed during download.");
        }
        expected = Some(total);
        report.extend(chunk);
        if report.len() == total {
            return String::from_utf8(report).map_err(|_| "The permission report was malformed.");
        }
    }
    Err("The permission report download timed out.")
}
