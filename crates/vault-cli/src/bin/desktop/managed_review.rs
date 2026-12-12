//! More-only directory and policy history review.

use vault_protocol::{
    RequestId, VaultId,
    broker::managed_review::{Kind, PAGE_LIMIT, Page, Request, Row},
};
use windows_sys::{Win32::Foundation::HWND, core::w};

use super::{Completed, VAULT_FIELD, read_id, run_request, set_controls, status};
use crate::dialogs::{activity_time, task_button, task_dialog};

const SWITCH: i32 = 1900;
const PREVIOUS: i32 = 1901;
const NEXT: i32 = 1902;
const REFRESH: i32 = 1903;

pub(super) struct ResultPage {
    request: Request,
    page: Result<(Page, Option<RequestId>), &'static str>,
}

pub(super) fn open(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        status(window, "Choose a vault to review.");
        return;
    };
    fetch(
        window,
        Request {
            vault,
            kind: Kind::Administrators,
            offset: 0,
        },
        None,
    );
}

fn fetch(window: HWND, request: Request, review: Option<RequestId>) {
    let message = match request.kind {
        Kind::Administrators | Kind::AdministratorPage => "Loading domain administrators…",
        Kind::History => "Loading observed policy revisions…",
    };
    run_request(window, message, move || {
        Ok(Completed::ManagedReview(ResultPage {
            request,
            page: vault_cli::request_managed_review(request, review),
        }))
    });
}

pub(super) fn show(window: HWND, result: ResultPage) {
    let ResultPage { request, page } = result;
    set_controls(window, true);
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(request.vault) {
        return;
    }
    let (page, review) = match page {
        Ok((page, review)) => (Ok(page), review),
        Err(reason) => (Err(reason), None),
    };
    let (title, switch) = match request.kind {
        Kind::Administrators | Kind::AdministratorPage => {
            (w!("Domain administrators"), w!("Policy revision history"))
        }
        Kind::History => (w!("Policy revision history"), w!("Domain administrators")),
    };
    let mut actions = vec![
        task_button(SWITCH, switch),
        task_button(REFRESH, w!("Refresh")),
    ];
    if request.offset != 0 && page.is_ok() {
        actions.push(task_button(PREVIOUS, w!("Previous page")));
    }
    if page.as_ref().is_ok_and(|page| page.more) {
        actions.push(task_button(NEXT, w!("Next page")));
    }
    let text = match &page {
        Ok(page) if page.rows.is_empty() => match request.kind {
            Kind::Administrators | Kind::AdministratorPage => {
                "The configured directory returned no in-domain administrators.".to_owned()
            }
            Kind::History => "There are no policy revisions on this page.".to_owned(),
        },
        Ok(page) => page
            .rows
            .iter()
            .map(row_text)
            .collect::<Vec<_>>()
            .join("\n\n"),
        Err(message) => (*message).to_owned(),
    };
    status(window, "");
    let choice = task_dialog(
        window,
        w!("Mexasafe · Managed vault"),
        title,
        &text,
        &actions,
        false,
    );
    if read_id(window, VAULT_FIELD).map(VaultId) != Some(request.vault) {
        return;
    }
    let (next, review) = match choice {
        Ok(SWITCH) => (
            Request {
                kind: match request.kind {
                    Kind::Administrators | Kind::AdministratorPage => Kind::History,
                    Kind::History => Kind::Administrators,
                },
                offset: 0,
                ..request
            },
            None,
        ),
        Ok(REFRESH) => (
            Request {
                offset: 0,
                ..request
            },
            None,
        ),
        Ok(PREVIOUS) if request.offset != 0 && page.is_ok() => (
            Request {
                offset: request.offset.saturating_sub(PAGE_LIMIT as u16),
                ..request
            },
            review,
        ),
        Ok(NEXT) if page.as_ref().is_ok_and(|page| page.more) => (
            Request {
                offset: request.offset.saturating_add(PAGE_LIMIT as u16),
                ..request
            },
            review,
        ),
        Err(reason) => {
            status(window, reason);
            return;
        }
        _ => return,
    };
    fetch(window, next, review);
}

fn row_text(row: &Row) -> String {
    match row {
        Row::Administrator { account, .. } => account.clone(),
        Row::Observation {
            ordinal,
            unix_seconds,
            revision,
        } => {
            let time = activity_time(*unix_seconds)
                .unwrap_or_else(|| format!("{unix_seconds} (Unix time)"));
            let digest = revision
                .digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!(
                "Revision {ordinal} · {time}\n{} assigned accounts · {} group rules\n{digest}",
                revision.principals, revision.group_rules
            )
        }
    }
}
