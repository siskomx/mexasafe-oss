//! Release a database collection key after exact approval and presence.

use vault_core::storage::envelope::{self, CollectionIdentity, CollectionKey, RecipientKind};
use vault_protocol::database::Access;

use crate::{
    auth::{
        ledger::{self, DatabaseAdmission, DatabaseWriteOutcome, Ledger},
        presence::Observation,
        verify::VerifiedAssertion,
    },
    coordinator::{self, AuthenticationEvidence, Coordinator, DocumentTarget},
    sessions::{Denied, ExecutionIdentity, RevokeReason},
};

/// Charge the approved execution and durably record it before data work.
pub(super) fn admit(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    operation: crate::coordinator::DatabaseAccess,
    audit: Option<&Ledger>,
) -> Result<Option<DatabaseAdmission>, ledger::Error> {
    authority
        .admit_database_call(caller, target, operation)
        .map_err(ledger::Error::Authority)?;
    audit
        .map(|audit| audit.record_database_admission(target, caller, operation))
        .transpose()
}

pub(super) fn finish_write(
    audit: Option<&Ledger>,
    target: DocumentTarget,
    admission: Option<DatabaseAdmission>,
    outcome: DatabaseWriteOutcome,
) {
    if let (Some(audit), Some(admission)) = (audit, admission)
        && audit.record_database_outcome(admission, outcome).is_err()
    {
        // Preserve the data engine's response even if the separate audit
        // ledger cannot append. The durable admission remains available.
        #[cfg(windows)]
        crate::host::publish_audit_notice(
            target.vault,
            crate::audit_health::Notice::OutcomeMissing,
        );
        #[cfg(not(windows))]
        let _ = target;
    }
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Ledger(ledger::Error),
    Envelope(envelope::Error),
    Storage(super::sqlite::Error),
}

pub(crate) enum Route {
    Sqlite,
    #[cfg(any(windows, test))]
    Postgres([u8; 32]),
    #[cfg(any(windows, test))]
    SqlServer([u8; 32]),
}

pub(crate) struct Scope {
    pub target: DocumentTarget,
    pub collection: CollectionIdentity,
    pub access: Access,
    pub route: Route,
}

pub(crate) fn verify_key(
    authority: &Coordinator,
    execution: ExecutionIdentity,
    scope: Scope,
    ledger: &mut Ledger,
    assertion: VerifiedAssertion,
    presence: Observation,
    verify_storage: impl FnOnce(
        &CollectionKey,
        &dyn Fn() -> Result<(), coordinator::Error>,
    ) -> Result<(), Error>,
) -> Result<(CollectionKey, AuthenticationEvidence), Error> {
    let recipient = assertion.recipient();
    if scope.target.session != presence.session
        || scope.target.vault != recipient.vault
        || scope.collection.vault != recipient.vault
        || execution.principal != recipient.principal
        || recipient != presence.recipient
        || recipient.kind != RecipientKind::Credential
    {
        return Err(Error::Authority(coordinator::Error::Denied(
            Denied::InvalidApproval,
        )));
    }
    let evidence = AuthenticationEvidence {
        challenge: assertion.challenge(),
        credential: recipient.record_id,
        execution,
        presence_profile: presence.profile,
        presence_valid_until: presence.valid_until,
    };
    let check = || authority.validate_database_approval(scope.target, &evidence, scope.access);
    check().map_err(Error::Authority)?;
    let prepared = (|| {
        let resource = scope.target.resource;
        let route = match scope.route {
            Route::Sqlite => ledger.database_resource(
                resource,
                recipient.record_id,
                recipient.principal,
                scope.collection,
            ),
            #[cfg(any(windows, test))]
            Route::Postgres(destination) => ledger.postgres_resource(
                resource,
                recipient.record_id,
                recipient.principal,
                scope.collection,
                destination,
            ),
            #[cfg(any(windows, test))]
            Route::SqlServer(destination) => ledger.sqlserver_resource(
                resource,
                recipient.record_id,
                recipient.principal,
                scope.collection,
                destination,
            ),
        }
        .map_err(Error::Ledger)?;
        let durable = ledger
            .accept(evidence.challenge, assertion)
            .map_err(Error::Ledger)?;
        let key = durable
            .into_recipient_key()
            .map_err(Error::Envelope)?
            .unwrap_collection(scope.collection, &route.envelope)
            .map_err(Error::Envelope)?;
        verify_storage(&key, &check)?;
        check().map_err(Error::Authority)?;
        Ok(key)
    })();
    if prepared.is_err() {
        let _ = authority.revoke(scope.target.session, RevokeReason::VerificationFailed);
    }
    prepared.map(|key| (key, evidence))
}
