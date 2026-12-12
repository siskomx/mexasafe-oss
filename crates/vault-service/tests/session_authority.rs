use vault_core::policy::{Grant, PrincipalId};
use vault_protocol::{Operation, ProfileId, ResourceId, SessionId, VaultId};
use vault_service::sessions::*;

fn approval() -> Approval {
    Approval {
        execution: ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 42,
            windows_session: 12,
            process_instance: [2; 16],
            profile: ProfileId([3; 16]),
        },
        vault: VaultId([4; 16]),
        resources: vec![ResourceId([5; 16])],
        operations: vec![Operation::View, Operation::Edit],
        credential: [6; 16],
        presence_profile: PresenceProfile::ConnectionMonitored,
        policy_revision: 7,
        revocation_generation: 8,
        expires_at: 100,
        presence_valid_until: 50,
    }
}

fn grants(a: &Approval) -> Vec<Grant> {
    vec![Grant {
        principal: a.execution.principal,
        vault: a.vault,
        resources: a.resources.clone(),
        operations: a.operations.clone(),
    }]
}

fn check<'a>(a: &Approval, grants: &'a [Grant]) -> Check<'a> {
    Check {
        caller: a.execution,
        vault: a.vault,
        resource: a.resources[0],
        operation: Operation::Edit,
        now: 20,
        policy_revision: a.policy_revision,
        revocation_generation: a.revocation_generation,
        grants,
    }
}

fn active(a: &Approval) -> Session {
    let mut session = Session::new(SessionId([9; 16]));
    session.begin_authentication().unwrap();
    session.activate(a.clone(), 10).unwrap();
    session
}

#[test]
fn authentication_and_approval_are_required_and_cannot_replace_active_authority() {
    let a = approval();
    let g = grants(&a);
    let mut s = Session::new(SessionId([9; 16]));
    assert_eq!(s.authorize(check(&a, &g)), Err(Denied::Inactive));
    assert_eq!(s.activate(a.clone(), 10), Err(Denied::InvalidTransition));
    s.begin_authentication().unwrap();
    assert_eq!(s.authorize(check(&a, &g)), Err(Denied::Inactive));
    s.activate(a.clone(), 10).unwrap();
    assert_eq!(s.begin_authentication(), Err(Denied::InvalidTransition));
    assert_eq!(s.activate(a.clone(), 10), Err(Denied::InvalidTransition));
    assert_eq!(s.authorize(check(&a, &g)), Ok(()));
}

#[test]
fn same_user_other_process_logon_and_profile_cannot_reuse_session() {
    let a = approval();
    let g = grants(&a);
    let mut s = active(&a);
    for caller in [
        ExecutionIdentity {
            process_instance: [99; 16],
            ..a.execution
        },
        ExecutionIdentity {
            logon: 99,
            ..a.execution
        },
        ExecutionIdentity {
            profile: ProfileId([99; 16]),
            ..a.execution
        },
        ExecutionIdentity {
            principal: PrincipalId([99; 16]),
            ..a.execution
        },
    ] {
        assert_eq!(
            s.authorize(Check {
                caller,
                ..check(&a, &g)
            }),
            Err(Denied::WrongCaller)
        );
    }
    assert_eq!(s.authorize(check(&a, &g)), Ok(()));
}

#[test]
fn current_grant_and_approved_scope_are_both_required() {
    let a = approval();
    let g = grants(&a);
    let mut s = active(&a);
    assert_eq!(s.authorize(check(&a, &[])), Err(Denied::PolicyDenied));
    for operation in [
        Operation::Export,
        Operation::Delete,
        Operation::DatabaseRead,
    ] {
        assert_eq!(
            s.authorize(Check {
                operation,
                ..check(&a, &g)
            }),
            Err(Denied::OutOfScope)
        );
    }
    assert_eq!(
        s.authorize(Check {
            resource: ResourceId([99; 16]),
            ..check(&a, &g)
        }),
        Err(Denied::OutOfScope)
    );
    assert_eq!(
        s.authorize(Check {
            vault: VaultId([99; 16]),
            ..check(&a, &g)
        }),
        Err(Denied::OutOfScope)
    );
}

#[test]
fn deadlines_and_policy_changes_revoke_before_next_operation() {
    let a = approval();
    let g = grants(&a);
    for (now, revision, generation, reason) in [
        (50, 7, 8, RevokeReason::PresenceFailed),
        (100, 7, 8, RevokeReason::Expired),
        (20, 9, 8, RevokeReason::PolicyChanged),
        (20, 7, 9, RevokeReason::PolicyChanged),
        (9, 7, 8, RevokeReason::PresenceFailed),
    ] {
        let mut s = active(&a);
        assert_eq!(
            s.authorize(Check {
                now,
                policy_revision: revision,
                revocation_generation: generation,
                ..check(&a, &g)
            }),
            Err(Denied::Inactive)
        );
        assert_eq!(s.state(), State::Revoking(reason));
        assert_eq!(s.authorize(check(&a, &g)), Err(Denied::Inactive));
    }
}

#[test]
fn revocation_denies_in_flight_publish_and_requires_cleanup_then_fresh_authentication() {
    let a = approval();
    let g = grants(&a);
    for reason in [
        RevokeReason::KeyRemoved,
        RevokeReason::PresenceFailed,
        RevokeReason::Logoff,
        RevokeReason::WorkstationLocked,
        RevokeReason::Sleep,
        RevokeReason::Expired,
        RevokeReason::ServiceRestart,
        RevokeReason::OwnerRevoked,
        RevokeReason::PolicyChanged,
        RevokeReason::IsolationFailed,
        RevokeReason::VerificationFailed,
    ] {
        let mut s = active(&a);
        s.authorize(check(&a, &g)).unwrap(); // admitted save
        s.revoke(reason);
        assert_eq!(s.authorize(check(&a, &g)), Err(Denied::Inactive)); // publication
        assert_eq!(s.begin_authentication(), Err(Denied::InvalidTransition));
        assert_eq!(s.activate(a.clone(), 21), Err(Denied::InvalidTransition));
        s.finish_revocation().unwrap();
        assert_eq!(s.authorize(check(&a, &g)), Err(Denied::Inactive));
        s.begin_authentication().unwrap();
        s.activate(a.clone(), 21).unwrap();
        assert_eq!(
            s.authorize(Check {
                now: 22,
                ..check(&a, &g)
            }),
            Ok(())
        );
    }
}

#[test]
fn invalid_approval_leaves_locked() {
    for a in [
        Approval {
            expires_at: 10,
            ..approval()
        },
        Approval {
            presence_valid_until: 10,
            ..approval()
        },
        Approval {
            operations: vec![],
            ..approval()
        },
        Approval {
            resources: vec![],
            ..approval()
        },
    ] {
        let mut s = Session::new(SessionId([9; 16]));
        s.begin_authentication().unwrap();
        assert_eq!(s.activate(a, 10), Err(Denied::InvalidApproval));
        assert_eq!(s.state(), State::Locked);
    }
}

#[test]
fn revoking_one_recipient_does_not_revoke_another() {
    let a = approval();
    let b = Approval {
        execution: ExecutionIdentity {
            principal: PrincipalId([99; 16]),
            ..a.execution
        },
        ..a.clone()
    };
    let mut first = active(&a);
    let mut second = active(&b);
    first.revoke(RevokeReason::KeyRemoved);
    assert_eq!(
        first.authorize(check(&a, &grants(&a))),
        Err(Denied::Inactive)
    );
    assert_eq!(second.authorize(check(&b, &grants(&b))), Ok(()));
}

fn verified_renewal<'a>(a: &Approval, grants: &'a [Grant]) -> VerifiedRenewal<'a> {
    VerifiedRenewal {
        credential: a.credential,
        execution: a.execution,
        expires_at: 150,
        presence_valid_until: 120,
        grants,
    }
}

#[test]
fn renewal_consumes_attempt_and_keeps_scope() {
    let a = approval();
    let g = grants(&a);
    let mut s = active(&a);
    let snapshot = |now| AuthoritySnapshot {
        now,
        policy_revision: a.policy_revision,
        revocation_generation: a.revocation_generation,
    };
    let first = s.begin_renewal(snapshot(20), 30).unwrap();
    s.complete_renewal(first, snapshot(25), verified_renewal(&a, &grants(&a)))
        .unwrap();
    let second = s.begin_renewal(snapshot(60), 65).unwrap();
    assert_eq!(
        s.complete_renewal(first, snapshot(61), verified_renewal(&a, &grants(&a))),
        Err(Denied::InvalidTransition)
    );
    assert_eq!(s.fail_renewal(first), Err(Denied::InvalidTransition));
    assert_eq!(
        s.authorize(Check {
            now: 61,
            operation: Operation::Export,
            ..check(&a, &g)
        }),
        Err(Denied::OutOfScope)
    );
    assert_eq!(
        s.authorize(Check {
            now: 61,
            ..check(&a, &g)
        }),
        Ok(())
    );
    assert_eq!(s.refresh_authority(snapshot(65)), Err(Denied::Inactive));
    assert_eq!(
        s.complete_renewal(second, snapshot(65), verified_renewal(&a, &grants(&a))),
        Err(Denied::InvalidTransition)
    );
    assert_eq!(s.state(), State::Revoking(RevokeReason::RenewalEnded));
}

#[test]
fn failed_or_late_renewal_leaves_session_revoked() {
    let a = approval();
    let snapshot = |now| AuthoritySnapshot {
        now,
        policy_revision: a.policy_revision,
        revocation_generation: a.revocation_generation,
    };
    let mut s = active(&a);
    let attempt = s.begin_renewal(snapshot(20), 60).unwrap();
    assert_eq!(
        s.complete_renewal(attempt, snapshot(50), verified_renewal(&a, &grants(&a))),
        Err(Denied::Inactive)
    );
    assert_eq!(s.state(), State::Revoking(RevokeReason::PresenceFailed));
    let mut s = active(&a);
    let attempt = s.begin_renewal(snapshot(20), 30).unwrap();
    s.fail_renewal(attempt).unwrap();
    assert_eq!(s.state(), State::Revoking(RevokeReason::RenewalEnded));
}

#[test]
fn framed_requests_cannot_lock_another_execution_or_reuse_revoked_authority() {
    use vault_protocol::{Command, ErrorCode, PROTOCOL_VERSION, Request, RequestId, Success, wire};
    use vault_service::ipc::{Context, dispatch_frame};

    let a = approval();
    let g = grants(&a);
    let mut s = active(&a);
    let id = s.id();
    let dispatch = |s: &mut Session, caller, command| {
        let request = Request {
            version: PROTOCOL_VERSION,
            id: RequestId([19; 16]),
            command,
        };
        let frame = wire::encode_request(&request).unwrap();
        let response = dispatch_frame(
            &frame,
            Some(s),
            Context {
                caller,
                pending_execution: None,
                now: 20,
                policy_revision: a.policy_revision,
                revocation_generation: a.revocation_generation,
                grants: &g,
            },
        )
        .unwrap();
        let response = wire::decode_response(&response).unwrap();
        assert_eq!(request.id, response.id);
        response.outcome
    };
    let lock = Command::Lock { session: id };
    let access = Command::CheckAccess {
        session: id,
        vault: a.vault,
        resource: a.resources[0],
        operation: Operation::Edit,
    };
    let stranger = ExecutionIdentity {
        process_instance: [16; 16],
        ..a.execution
    };
    assert_eq!(
        dispatch(&mut s, stranger, lock.clone()),
        Err(ErrorCode::AccessDenied)
    );
    assert_eq!(
        dispatch(&mut s, stranger, access.clone()),
        Err(ErrorCode::AccessDenied)
    );
    assert_eq!(
        dispatch(
            &mut s,
            a.execution,
            Command::Lock {
                session: SessionId([17; 16])
            }
        ),
        Err(ErrorCode::AccessDenied)
    );
    assert_eq!(
        dispatch(&mut s, a.execution, access.clone()),
        Ok(Success::AccessAllowed)
    );
    assert_eq!(
        dispatch(&mut s, a.execution, lock),
        Ok(Success::RevocationStarted)
    );
    assert_eq!(
        dispatch(&mut s, a.execution, access),
        Err(ErrorCode::AccessDenied)
    );
}

#[test]
fn renewal_rejects_another_credential_or_narrower_current_grants() {
    let a = approval();
    let full = grants(&a);
    let mut view_only = full.clone();
    view_only[0].operations = vec![Operation::View];
    let snapshot = |now| AuthoritySnapshot {
        now,
        policy_revision: a.policy_revision,
        revocation_generation: a.revocation_generation,
    };
    for evidence in [
        VerifiedRenewal {
            credential: [99; 16],
            ..verified_renewal(&a, &full)
        },
        verified_renewal(&a, &view_only),
    ] {
        let mut session = active(&a);
        let attempt = session.begin_renewal(snapshot(20), 40).unwrap();
        assert_eq!(
            session.complete_renewal(attempt, snapshot(30), evidence),
            Err(Denied::InvalidApproval)
        );
        assert_eq!(
            session.state(),
            State::Revoking(RevokeReason::VerificationFailed)
        );
    }
}
