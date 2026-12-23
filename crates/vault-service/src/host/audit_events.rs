//! Publish stable operational fields in the local Windows Application log.

use std::{
    fmt::Write,
    ptr::null,
    sync::atomic::{AtomicU64, Ordering},
};

use vault_protocol::{ProfileId, VaultId};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

use crate::audit_health::Notice;

pub(crate) fn publish_audit_notice(vault: VaultId, notice: Notice) -> bool {
    let (event_id, state, reason) = notice.fields();
    let severity = match notice {
        Notice::Degraded(_)
        | Notice::OutcomeMissing
        | Notice::HostedRevocationMissing
        | Notice::LifecycleMissing
        | Notice::CredentialLockMissing
        | Notice::ExportOutcomeMissing
        | Notice::RestoreOutcomeMissing
        | Notice::DeleteOutcomeMissing
        | Notice::BackupVerificationRecordMissing
        | Notice::RestoredVaultRecordMissing
        | Notice::HistoryOutcomeMissing
        | Notice::BackupNotVerified => EVENTLOG_WARNING_TYPE,
        Notice::Delivered | Notice::Idle | Notice::BackupVerified => EVENTLOG_INFORMATION_TYPE,
    };
    publish("MexasafeAudit", event_id, severity, vault.0, state, reason)
}

pub(super) fn publish_unavailable_document_profile(profile: ProfileId, reason: &'static str) {
    publish(
        "MexasafeApplications",
        4201,
        EVENTLOG_WARNING_TYPE,
        profile.0,
        "unavailable",
        reason,
    );
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn publish_protected_sharing_policy_failure(reason: &'static str) {
    publish(
        "MexasafeApplications",
        4214,
        EVENTLOG_WARNING_TYPE,
        vault_protocol::sharing::protected_folder_evidence::PROTECTED_SHARE_PROFILE.0,
        "protected-sharing-policy-refused",
        reason,
    );
}

pub(super) fn publish_enrollment_failure(vault: VaultId, reason: &str) {
    publish(
        "MexasafeApplications",
        4202,
        EVENTLOG_WARNING_TYPE,
        vault.0,
        "enrollment-failed",
        reason,
    );
}

pub(super) fn publish_association_failure(vault: VaultId, reason: &str) {
    publish(
        "MexasafeApplications",
        4203,
        EVENTLOG_WARNING_TYPE,
        vault.0,
        "association-failed",
        reason,
    );
}

pub(crate) fn publish_workspace_launch_failure(
    profile: ProfileId,
    stage: &str,
    status: Option<i32>,
) {
    let status = status.map_or_else(|| "unavailable".to_owned(), |code| format!("{code:#010x}"));
    publish(
        "MexasafeApplications",
        4204,
        EVENTLOG_WARNING_TYPE,
        profile.0,
        stage,
        &status,
    );
}

pub(super) fn publish_workspace_delivery_timeout(
    profile: ProfileId,
    session: vault_protocol::SessionId,
) {
    publish_workspace_launch_failure(profile, "document-delivery-timed-out", None);
    publish(
        "MexasafeApplications",
        4210,
        EVENTLOG_WARNING_TYPE,
        profile.0,
        &format_id(session.0),
        "document-delivery-timed-out",
    );
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn publish_folder_idle_lock(session: vault_protocol::SessionId, minutes: u32) {
    publish(
        "MexasafeApplications",
        4215,
        EVENTLOG_INFORMATION_TYPE,
        session.0,
        "folder-idle-lock",
        &format!("limit-minutes={minutes}"),
    );
}

/// Saves that wait for room, history deleted to make it (ADR 0822), and files
/// found at a locked folder's path (ADR 0804).
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn publish_protected_storage(
    session: vault_protocol::SessionId,
    state: &str,
    reason: &str,
) {
    let severity = if matches!(state, "history-deleted" | "save-completed") {
        EVENTLOG_INFORMATION_TYPE
    } else {
        EVENTLOG_WARNING_TYPE
    };
    publish(
        "MexasafeApplications",
        4216,
        severity,
        session.0,
        state,
        reason,
    );
}

pub(super) fn publish_workspace_lifecycle_failure(
    profile: ProfileId,
    session: vault_protocol::SessionId,
    stage: &str,
    exit_code: Option<u32>,
) {
    let status = exit_code.map_or_else(|| "unavailable".to_owned(), |code| format!("{code:#010x}"));
    publish(
        "MexasafeApplications",
        4211,
        EVENTLOG_WARNING_TYPE,
        profile.0,
        &format_id(session.0),
        &format!("{stage} {status}"),
    );
}

pub(super) fn publish_workspace_helper_unavailable(
    profile: ProfileId,
    helper: ProfileId,
    reason: &str,
) {
    publish(
        "MexasafeApplications",
        4208,
        EVENTLOG_WARNING_TYPE,
        profile.0,
        &format_id(helper.0),
        reason,
    );
}

pub(crate) fn publish_workspace_helper_started(
    profile: ProfileId,
    session: vault_protocol::SessionId,
    pid: std::num::NonZeroU32,
) {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    if !FIXTURE_ACTIVITY.load(Ordering::Relaxed) {
        return;
    }
    publish(
        "MexasafeApplications",
        4212,
        EVENTLOG_INFORMATION_TYPE,
        profile.0,
        &format_id(session.0),
        &format!("pid={pid}"),
    );
}

pub(crate) fn publish_workspace_process_enrolled(
    profile: ProfileId,
    root_pid: u32,
    root_created: u64,
    pid: u32,
    created: u64,
) {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    if !FIXTURE_ACTIVITY.load(Ordering::Relaxed) {
        return;
    }
    publish(
        "MexasafeApplications",
        4213,
        EVENTLOG_INFORMATION_TYPE,
        profile.0,
        "job-enrollment",
        &format!("root_pid={root_pid} root_created={root_created} pid={pid} created={created}"),
    );
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn publish_workspace_successor_transfer(
    profile: ProfileId,
    session: vault_protocol::SessionId,
) {
    publish(
        "MexasafeApplications",
        4209,
        EVENTLOG_INFORMATION_TYPE,
        profile.0,
        &format_id(session.0),
        "confirmed",
    );
}

/// ADR 0766 stage 6: count one accepted hardware assertion. The Application
/// log entry (source `MexasafeApplications`, event 4206) carries the session
/// ID, the kind of request, and the running count since the service started.
/// It holds no file name, scope, label, or key material. Counting the entries
/// between two times measures the touches in that interval.
pub(crate) fn record_hardware_approval(session: [u8; 16], kind: &str) -> u64 {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let ordinal = next_ordinal(&COUNT);
    #[cfg(not(test))]
    publish(
        "MexasafeApplications",
        4206,
        EVENTLOG_INFORMATION_TYPE,
        session,
        kind,
        &format!("count={ordinal}"),
    );
    #[cfg(test)]
    let _ = (session, kind);
    ordinal
}

// ADR 0776: only the disposable installed fixture emits a software-key approval event.
#[cfg(test)]
pub(crate) fn record_office_fixture_approval(session: [u8; 16]) {
    let ordinal = record_hardware_approval(session, "folder");
    publish(
        "MexasafeApplications",
        4206,
        EVENTLOG_INFORMATION_TYPE,
        session,
        "folder",
        &format!("count={ordinal} authenticator=software-fixture"),
    );
}

#[cfg(test)]
pub(crate) fn record_office_fixture_stage(session: [u8; 16], detail: &str) {
    // ADR 0776: include the stage in the disposable VM trace without exposing policy data.
    publish(
        "MexasafeApplications",
        4205,
        EVENTLOG_INFORMATION_TYPE,
        session,
        "software-fixture",
        detail,
    );
}

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn record_milestone_3_mount_stage(session: vault_protocol::SessionId, stage: &str) {
    if super::installed::milestone_3_authenticator().is_some() {
        record_office_fixture_stage(session.0, stage);
    }
}

fn next_ordinal(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn publish_workspace_delivery_diagnostics(
    profile: ProfileId,
    kind: &str,
    summary: &str,
) {
    publish(
        "MexasafeApplications",
        4205,
        EVENTLOG_INFORMATION_TYPE,
        profile.0,
        kind,
        summary,
    );
}

fn publish(
    source: &str,
    event_id: u32,
    severity: u16,
    id: [u8; 16],
    state: &str,
    reason: &str,
) -> bool {
    let source: Vec<_> = source.encode_utf16().chain([0]).collect();
    // SAFETY: A null server selects the local Windows Event Log. The source is
    // a terminated string valid through the call.
    let handle = unsafe { RegisterEventSourceW(null(), source.as_ptr()) };
    if handle.is_null() {
        return false;
    }
    let formatted_id = format_id(id);
    let fields = [formatted_id.as_str(), state, reason]
        .map(|text| text.encode_utf16().chain([0]).collect::<Vec<_>>());
    let strings = fields.each_ref().map(|value| value.as_ptr());
    // SAFETY: The event source handle is owned here. All insertion strings are
    // terminated and remain valid until ReportEventW returns. SID and raw data
    // are absent, and the string count matches the array.
    unsafe {
        let accepted = ReportEventW(
            handle,
            severity,
            0,
            event_id,
            std::ptr::null_mut(),
            strings.len() as u16,
            0,
            strings.as_ptr(),
            null(),
        ) != 0;
        DeregisterEventSource(handle);
        accepted
    }
}

fn format_id(id: [u8; 16]) -> String {
    let mut formatted = String::with_capacity(32);
    for byte in id {
        write!(formatted, "{byte:02x}").expect("writing to a String cannot fail");
    }
    formatted
}

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
static FIXTURE_ACTIVITY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn enable_fixture_activity() {
    FIXTURE_ACTIVITY.store(true, Ordering::Relaxed);
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn publish_workspace_activity(profile: ProfileId, provider: &str, summary: &str) {
    #[cfg(test)]
    if !FIXTURE_ACTIVITY.load(Ordering::Relaxed) {
        return;
    }
    publish(
        "MexasafeApplications",
        4207,
        EVENTLOG_INFORMATION_TYPE,
        profile.0,
        provider,
        summary,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // ADR 0766 stage 6.
    #[test]
    fn hardware_approvals_are_numbered_in_order() {
        let counter = AtomicU64::new(0);
        assert_eq!(
            [
                next_ordinal(&counter),
                next_ordinal(&counter),
                next_ordinal(&counter)
            ],
            [1, 2, 3]
        );
        let first = record_hardware_approval([1; 16], "document");
        assert!(record_hardware_approval([1; 16], "document") > first);
    }
}
