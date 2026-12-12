//! Bind the exact program policy snapshot to the hardware-approved folder unlock.

use std::{
    collections::BTreeMap,
    fmt::Write,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use vault_protocol::{RequestId, prompt};

use crate::{
    coordinator::{Coordinator, Error},
    documents::{
        approval::PreparedFolder,
        endpoint::workspace::protected_folder_admission::ProgramAdmission, folder::SessionFolder,
    },
    installed_policy::ProtectedFolderProgram,
};

use super::{
    ApprovalDeclined, ApprovalRequest, CancellationRelay, FolderApprovalError, LaunchIdentity,
    MigratedDirectory, PresenceProfile, Provider, SuspendedProcess, remaining,
};

pub(in crate::host::broker) struct ProtectedProgramReview {
    programs: BTreeMap<String, ProtectedFolderProgram>,
    text: String,
    pub(in crate::host::broker) path: std::path::PathBuf,
    pub(in crate::host::broker) convert: bool,
    pub(in crate::host::broker) digest: [u8; 32],
}

impl ProtectedProgramReview {
    pub(in crate::host::broker) fn new(
        programs: BTreeMap<String, ProtectedFolderProgram>,
        path: std::path::PathBuf,
        convert: bool,
    ) -> Option<Self> {
        let text = review_text(&programs)?;
        let label = path.to_str()?;
        if !vault_protocol::broker::import::valid_source_path(label) {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe protected-folder programs v2\0");
        digest.update([u8::from(convert)]);
        digest.update(label.as_bytes());
        digest.update([0]);
        digest.update(text.as_bytes());
        let digest = digest.finalize().into();
        Some(Self {
            programs,
            text,
            digest,
            path,
            convert,
        })
    }
}

pub(in crate::host::broker) struct PreparedProtectedFolder {
    folder: PreparedFolder,
    programs: BTreeMap<String, ProtectedFolderProgram>,
}

impl PreparedProtectedFolder {
    pub(in crate::host::broker) fn activate(
        self,
        authority: &Coordinator,
    ) -> Result<(SessionFolder, ProgramAdmission), Error> {
        let folder = self.folder.activate(authority)?;
        Ok((folder, ProgramAdmission::new(self.programs)))
    }
}

impl Provider {
    pub(in crate::host::broker) fn approve_protected_programs(
        &self,
        authority: &Coordinator,
        launch: &LaunchIdentity,
        request: ApprovalRequest,
        migration: Option<MigratedDirectory>,
        review: ProtectedProgramReview,
    ) -> Result<PreparedProtectedFolder, FolderApprovalError> {
        use FolderApprovalError::{Canceled, Expired, Failed};
        use prompt::document_change::{Action, Offer, Scope};

        let intent = &request.intent;
        if launch.execution() != intent.execution
            || launch.execution().profile == self.prompt_profile
            || intent.presence_profile != PresenceProfile::ConnectionMonitored
        {
            return Err(Failed);
        }
        let ProtectedProgramReview {
            programs,
            text,
            digest,
            path,
            convert,
        } = review;
        let label = path.to_str().ok_or(Failed)?;
        authority
            .require_protected_folder_programs(request.attempt, request.deadline, intent, digest)
            .map_err(|_| Failed)?;
        let resolved = self
            .catalog
            .resolve_folder(authority, &request, migration, true, None)?;
        let resource = resolved
            .empty_root_anchor()
            .or_else(|| request.intent.resources.first().copied())
            .ok_or(Failed)?;
        let enrollment = resolved
            .ledger
            .current(intent.credential)
            .map_err(|_| Failed)?;
        let assertion = enrollment
            .request(request.attempt.challenge)
            .map_err(|_| Failed)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Failed)?;
        let ApprovalRequest {
            attempt,
            deadline,
            intent,
            cancellation,
            interactive,
            ..
        } = request;
        let verify_for_ms = remaining(deadline.min(intent.expires_at), authority.now())?;
        let end = Instant::now() + Duration::from_millis(u64::from(verify_for_ms));
        let current = || {
            interactive.require_current().is_ok()
                && authority
                    .require_protected_folder_programs(attempt, deadline, &intent, digest)
                    .is_ok()
        };
        let native_proof = || {
            let launch = launch
                .for_profile(self.prompt_profile)
                .map_err(|_| Failed)?;
            let child =
                SuspendedProcess::start_approval(launch, &self.executable, &self.workspace_parent)
                    .map_err(|_| Failed)?;
            if !current() {
                return Err(Failed);
            }
            let relay = CancellationRelay::new(cancellation).map_err(|_| Failed)?;
            let (process, endpoint) = relay.launch_prompt(child).map_err(|_| Failed)?;
            let proof = endpoint.exchange_document_change(
                &Offer {
                    binding: prompt::Binding {
                        id: RequestId(id),
                        session: attempt.session,
                        challenge: attempt.challenge,
                    },
                    scope: Scope {
                        vault: intent.vault,
                        resource,
                        profile: intent.execution.profile,
                        action: Action::ApproveProtectedPrograms { digest, convert },
                        user_label: &resolved.user_label,
                        application_label: label,
                        document_label: &text,
                        verify_for_ms,
                    },
                    rp_id: assertion.rp_id(),
                    credential: assertion.credential_id(),
                    prf_input: assertion.prf_input(),
                },
                &enrollment,
                end,
                current,
            );
            if Instant::now() >= end {
                return Err(Expired);
            }
            let proof = proof.map_err(|_| Failed)?.ok_or(Canceled)?;
            process
                .wait_for_exit(
                    Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
                )
                .map_err(|_| Failed)?;
            Ok(proof)
        };
        #[cfg(test)]
        let proof = if let Some(authenticator) = &self.software_authenticator {
            authenticator
                .lock()
                .map_err(|_| Failed)?
                .verify_fixture_approval(authority, &enrollment, attempt.challenge, &assertion)
                .ok_or(Canceled)?
        } else {
            native_proof()?
        };
        #[cfg(not(test))]
        let proof = native_proof()?;

        if !current() || Instant::now() >= end {
            return Err(Failed);
        }
        let presence = (self.observe_presence)(
            authority,
            attempt.session,
            proof.recipient(),
            intent.presence_profile,
        )?;
        let folder = resolved
            .prepare(authority, attempt.session, &intent, proof, presence)
            .map_err(|ApprovalDeclined| Failed)?;
        Ok(PreparedProtectedFolder { folder, programs })
    }
}

fn review_text(programs: &BTreeMap<String, ProtectedFolderProgram>) -> Option<String> {
    let mut review = String::new();
    for (key, program) in programs {
        if !review.is_empty() {
            review.push('\n');
        }
        let path = program.path.to_str()?;
        if !key.eq_ignore_ascii_case(path) || program.signer_sha256 == [0; 32] {
            return None;
        }
        review.push_str(path);
        review.push('\n');
        for byte in program.signer_sha256 {
            write!(&mut review, "{byte:02x}").ok()?;
        }
        if review.len() > prompt::document_change::MAX_PROGRAM_REVIEW_BYTES {
            return None;
        }
    }
    (!review.is_empty()).then_some(review)
}

#[cfg(test)]
mod tests {
    use vault_core::{
        policy::{Grant, PrincipalId},
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::{Operation, ProfileId, ResourceId, VaultId};

    use super::*;
    use crate::{
        auth::{
            ledger::{Ledger, LedgerKey},
            software_authenticator::SoftwareAuthenticator,
        },
        coordinator::ApprovalIntent,
        sessions::ExecutionIdentity,
    };

    #[test]
    fn protected_program_review_requires_its_own_pending_hardware_challenge() {
        let path = r"C:\Windows\explorer.exe";
        let review_for = |pin, folder: &str, convert| {
            ProtectedProgramReview::new(
                BTreeMap::from([(
                    path.to_ascii_lowercase(),
                    ProtectedFolderProgram {
                        path: path.into(),
                        signer_sha256: [pin; 32],
                    },
                )]),
                folder.into(),
                convert,
            )
            .unwrap()
        };
        let review = review_for(1, r"C:\Documents\Accounting", true);
        let substituted = review_for(2, r"C:\Documents\Accounting", true);
        assert_ne!(review.digest, substituted.digest);
        assert_ne!(
            review.digest,
            review_for(1, r"C:\Documents\Accounting", false).digest
        );
        assert_ne!(
            review.digest,
            review_for(1, r"C:\Documents\Different", true).digest
        );

        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let authority = Coordinator::new(
            [8; 8],
            4,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::BrowseMetadata],
            }],
        );
        let deadline = authority.now() + 60_000;
        let intent = ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential: [9; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };

        let metadata = authority
            .begin_folder_metadata_authentication(deadline, intent.clone())
            .unwrap();
        assert!(
            authority
                .require_protected_folder_programs(metadata, deadline, &intent, review.digest)
                .is_err()
        );
        let approved = authority
            .begin_protected_folder_authentication(deadline, intent.clone(), review.digest)
            .unwrap();
        assert_ne!(approved.challenge, metadata.challenge);
        assert!(
            authority
                .require_protected_folder_programs(approved, deadline, &intent, substituted.digest)
                .is_err()
        );
        assert!(
            authority
                .require_protected_folder_programs(approved, deadline, &intent, review.digest)
                .is_ok()
        );

        let mut key = SoftwareAuthenticator::new(
            RecipientIdentity {
                vault,
                kind: RecipientKind::Credential,
                principal: execution.principal,
                record_id: intent.credential,
                key_id: [10; 16],
            },
            "vault.example.invalid",
        );
        struct TestLedger(std::path::PathBuf);
        impl Drop for TestLedger {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = TestLedger(std::env::temp_dir().join(format!(
            "mexasafe-program-approval-{:032x}.db",
            u128::from_be_bytes(nonce),
        )));
        let mut ledger = Ledger::create(
            &path.0,
            LedgerKey::from_protected_storage(vault, zeroize::Zeroizing::new([12; 32])),
        )
        .unwrap();
        ledger.insert(key.enrollment([11; 32])).unwrap();
        let enrollment = ledger.current(intent.credential).unwrap();
        let request = enrollment.request(approved.challenge).unwrap();
        let proof = key
            .verify_fixture_approval(&authority, &enrollment, approved.challenge, &request)
            .expect("software FIDO2 proof for the reviewed program list");
        assert_eq!(proof.challenge(), approved.challenge);
        assert!(ledger.accept(approved.challenge, proof).is_ok());
        assert!(
            key.verify_fixture_approval(&authority, &enrollment, metadata.challenge, &request)
                .is_none()
        );
    }
}
