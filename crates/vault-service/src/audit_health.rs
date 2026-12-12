//! Rate-limit scheduled audit delivery notices without retaining diagnostics.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    Ledger,
    Credential,
    Journal,
    Receiver,
    CommitUnconfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Notice {
    Degraded(Failure),
    Delivered,
    Idle,
    OutcomeMissing,
    CredentialLockMissing,
    ExportOutcomeMissing,
    RestoreOutcomeMissing,
    BackupVerified,
    BackupNotVerified,
    DeleteOutcomeMissing,
    #[cfg(windows)]
    HostedRevocationMissing,
    #[cfg(windows)]
    LifecycleMissing,
    #[cfg(windows)]
    BackupVerificationRecordMissing,
    #[cfg(windows)]
    RestoredVaultRecordMissing,
    #[cfg(windows)]
    HistoryOutcomeMissing,
}

impl Notice {
    pub(crate) fn fields(self) -> (u32, &'static str, &'static str) {
        match self {
            Self::Degraded(failure) => (
                4101,
                "degraded",
                match failure {
                    Failure::Ledger => "ledger-unavailable",
                    Failure::Credential => "credential-unavailable",
                    Failure::Journal => "journal-not-advanced",
                    Failure::Receiver => "receiver-unavailable-or-rejected",
                    Failure::CommitUnconfirmed => "commit-unconfirmed",
                },
            ),
            Self::Delivered => (4102, "delivered", "remote-commit-confirmed"),
            Self::Idle => (4103, "idle", "no-pending-batch"),
            Self::OutcomeMissing => (4104, "degraded", "write-outcome-not-recorded"),
            Self::CredentialLockMissing => (4105, "degraded", "credential-lock-not-recorded"),
            Self::ExportOutcomeMissing => (4106, "degraded", "export-outcome-not-recorded"),
            Self::RestoreOutcomeMissing => (4107, "degraded", "restore-outcome-not-recorded"),
            Self::BackupVerified => (4108, "verified", "backup-integrity-confirmed"),
            Self::BackupNotVerified => (4109, "unverified", "backup-verification-incomplete"),
            Self::DeleteOutcomeMissing => (4110, "degraded", "delete-outcome-not-recorded"),
            #[cfg(windows)]
            Self::HostedRevocationMissing => (4111, "degraded", "hosted-revocation-not-recorded"),
            #[cfg(windows)]
            Self::LifecycleMissing => (4112, "degraded", "session-event-not-recorded"),
            #[cfg(windows)]
            Self::BackupVerificationRecordMissing => {
                (4113, "degraded", "backup-verification-not-recorded")
            }
            #[cfg(windows)]
            Self::RestoredVaultRecordMissing => (4114, "degraded", "restored-vault-not-recorded"),
            #[cfg(windows)]
            Self::HistoryOutcomeMissing => (4115, "degraded", "history-outcome-not-recorded"),
        }
    }
}

#[derive(Default)]
pub(crate) struct Health {
    consecutive_failures: u8,
    reported_failure: Option<Failure>,
    confirmed: bool,
}

impl Health {
    pub(crate) fn observe(
        &mut self,
        outcome: Result<bool, Failure>,
        publish: impl FnOnce(Notice) -> bool,
    ) {
        match outcome {
            Err(failure) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= 3
                    && self.reported_failure.is_none()
                    && publish(Notice::Degraded(failure))
                {
                    self.reported_failure = Some(failure);
                }
            }
            Ok(true) => {
                self.consecutive_failures = 0;
                if (!self.confirmed || self.reported_failure.is_some())
                    && publish(Notice::Delivered)
                {
                    self.reported_failure = None;
                    self.confirmed = true;
                }
            }
            Ok(false) => {
                self.consecutive_failures = 0;
                if matches!(
                    self.reported_failure,
                    Some(Failure::Ledger | Failure::Credential | Failure::Journal)
                ) && publish(Notice::Idle)
                {
                    self.reported_failure = None;
                    self.confirmed = false;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_verification_notices_use_fixed_fields() {
        assert_eq!(
            Notice::BackupVerified.fields(),
            (4108, "verified", "backup-integrity-confirmed")
        );
        assert_eq!(
            Notice::BackupNotVerified.fields(),
            (4109, "unverified", "backup-verification-incomplete")
        );
    }

    #[test]
    fn unsaved_restore_outcome_has_an_opaque_event() {
        assert_eq!(
            Notice::RestoreOutcomeMissing.fields(),
            (4107, "degraded", "restore-outcome-not-recorded")
        );
        assert_eq!(
            Notice::DeleteOutcomeMissing.fields(),
            (4110, "degraded", "delete-outcome-not-recorded")
        );
    }

    #[test]
    fn reports_sustained_failure_and_only_reports_remote_recovery_after_delivery() {
        let mut health = Health::default();
        let mut notices = Vec::new();
        let mut observe = |outcome| {
            health.observe(outcome, |notice| {
                notices.push(notice.fields());
                true
            })
        };
        observe(Err(Failure::Receiver));
        observe(Ok(false));
        for _ in 0..5 {
            observe(Err(Failure::CommitUnconfirmed));
        }
        observe(Ok(false));
        observe(Ok(true));
        observe(Ok(true));
        assert_eq!(
            notices,
            [
                (4101, "degraded", "commit-unconfirmed"),
                (4102, "delivered", "remote-commit-confirmed")
            ]
        );
    }

    #[test]
    fn retries_a_failed_publication_and_reports_local_recovery_without_claiming_delivery() {
        assert_eq!(
            Notice::OutcomeMissing.fields(),
            (4104, "degraded", "write-outcome-not-recorded")
        );
        assert_eq!(
            Notice::CredentialLockMissing.fields(),
            (4105, "degraded", "credential-lock-not-recorded")
        );
        assert_eq!(
            Notice::ExportOutcomeMissing.fields(),
            (4106, "degraded", "export-outcome-not-recorded")
        );
        let mut health = Health::default();
        for failure in [Failure::Ledger, Failure::Credential] {
            health.observe(Err(failure), |_| panic!("premature failure notice"));
        }
        health.observe(Err(Failure::Journal), |notice| {
            assert_eq!(notice, Notice::Degraded(Failure::Journal));
            false
        });
        health.observe(Err(Failure::Journal), |notice| {
            assert_eq!(notice, Notice::Degraded(Failure::Journal));
            true
        });
        health.observe(Ok(false), |notice| {
            assert_eq!(notice.fields(), (4103, "idle", "no-pending-batch"));
            true
        });
        health.observe(Ok(false), |_| panic!("repeated idle notice"));
    }
}
