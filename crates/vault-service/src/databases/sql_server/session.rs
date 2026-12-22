//! Bind each SQL Server call to the live, single-operation connector approval.

use std::{io, sync::Arc};

use vault_core::storage::envelope::CollectionKey;
use vault_protocol::{
    RequestId,
    database::{self, Access, Command, RecordId, Reply},
};

use crate::{
    auth::ledger::{DatabaseWriteOutcome, Ledger},
    coordinator::{self, AuthenticationEvidence, Coordinator, DatabaseAccess, DocumentTarget},
    sessions::ExecutionIdentity,
    windows_security::PinnedServiceDirectory,
};

use super::{ConfiguredServer, LoginScope, credentials, maintenance, odbc, records};
use crate::databases::{
    approval,
    endpoint::{DispatchError, describe, send},
};

pub(crate) struct Prepared {
    pub target: DocumentTarget,
    pub access: Access,
    pub server: Arc<ConfiguredServer>,
    pub key: CollectionKey,
    pub evidence: AuthenticationEvidence,
    pub audit: Ledger,
    pub ledger_directory: PinnedServiceDirectory,
}

pub(crate) struct Session {
    target: DocumentTarget,
    caller: ExecutionIdentity,
    access: Access,
    connection: odbc::Connection,
    authority: Arc<Coordinator>,
    key: CollectionKey,
    audit: Ledger,
    _ledger_directory: PinnedServiceDirectory,
}

impl Prepared {
    pub(crate) fn execution(&self) -> ExecutionIdentity {
        self.evidence.execution
    }

    pub(crate) fn activate(self, authority: Arc<Coordinator>) -> Option<Session> {
        #[cfg(test)]
        let trace = |stage| crate::host::record_sql_fixture_stage(self.target.session, stage);
        #[cfg(test)]
        trace("sql-session-activate");
        let caller = self.execution();
        authority
            .activate(self.target.session, self.evidence)
            .ok()?;
        if authority.database_access(caller, self.target) != Some(self.access) {
            return None;
        }
        self.audit.verify_database_audit().ok()?;
        #[cfg(test)]
        trace("sql-audit-accepted");
        let scope = LoginScope::for_access(self.access)?;
        let login = self.server.login(self.access)?;
        let password = credentials::read(&self.server, scope).ok()?;
        #[cfg(test)]
        trace("sql-credentials-accepted");
        let mut connection = odbc::Connection::open(odbc::Endpoint {
            host: &self.server.host,
            port: self.server.port,
            database: self.server.connection_database(self.access)?,
            user: &login.user,
            password: std::str::from_utf8(&password).ok()?,
        })
        .ok()?;
        #[cfg(test)]
        {
            connection.fixture_session = Some(self.target.session);
            trace("sql-odbc-connected");
        }
        let (version, expected_version) = schema_probe(self.access);
        let current = || {
            (authority.database_access(caller, self.target) == Some(self.access))
                .then_some(())
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        };
        if connection
            .execute(version, &[], 2, current, maintenance::scalar)
            .ok()?
            != expected_version
        {
            return None;
        }
        #[cfg(test)]
        trace("sql-schema-accepted");
        Some(Session {
            target: self.target,
            caller,
            access: self.access,
            connection,
            authority,
            key: self.key,
            audit: self.audit,
            _ledger_directory: self.ledger_directory,
        })
    }
}

fn schema_probe(access: Access) -> (&'static str, i64) {
    match access {
        Access::Backup | Access::Restore => ("EXEC mexasafe.control_version", 3),
        _ => ("EXEC mexasafe.gateway_version", 1),
    }
}

impl Session {
    pub(crate) fn is_current(&self) -> bool {
        self.authority.database_access(self.caller, self.target) == Some(self.access)
    }

    pub(crate) fn dispatch<T, E>(
        &mut self,
        caller: ExecutionIdentity,
        bytes: &[u8],
        label: Option<&str>,
        mut deliver: impl FnMut(&[u8]) -> Result<T, E>,
    ) -> Result<T, DispatchError<E>> {
        let request = database::decode_request(bytes).map_err(DispatchError::Frame)?;
        if request.session != self.target.session || caller != self.caller || !self.is_current() {
            return send(request.id, Reply::Denied, &mut deliver);
        }
        let reply = match (self.access, request.command) {
            (_, Command::Status) => Reply::Active(self.access),
            (_, Command::Describe) => {
                return describe(
                    &self.authority,
                    caller,
                    self.target,
                    request.id,
                    label,
                    &mut deliver,
                );
            }
            (_, Command::Lock) => self
                .authority
                .lock_database(caller, self.target)
                .map_or(Reply::Denied, |()| Reply::Locked),
            (Access::Read, Command::Read(record)) => {
                if let Err(error) = approval::admit(
                    &self.authority,
                    caller,
                    self.target,
                    DatabaseAccess::Read,
                    Some(&self.audit),
                ) {
                    return send(request.id, admission_refusal(error), &mut deliver);
                }
                let current =
                    || require(&self.authority, caller, self.target, DatabaseAccess::Read);
                let result = records::read(
                    &mut self.connection,
                    &self.key,
                    self.target.resource,
                    record,
                    current,
                );
                if let Ok(record) = result {
                    let reply = record
                        .as_ref()
                        .map_or(Reply::Missing, |record| Reply::Found {
                            revision: record.revision,
                            value: &record.value,
                        });
                    return match self.authority.deliver_database(caller, self.target, || {
                        send(request.id, reply, &mut deliver)
                    }) {
                        Ok(result) => result,
                        Err(_) => send(request.id, Reply::Denied, &mut deliver),
                    };
                }
                if self.is_current() {
                    Reply::Failed
                } else {
                    Reply::Denied
                }
            }
            (
                Access::Create,
                Command::Put {
                    record,
                    expected_revision: 0,
                    value,
                },
            ) => self.write(
                DatabaseAccess::Create,
                record,
                records::Change::Create(value),
            ),
            (
                Access::Update,
                Command::Put {
                    record,
                    expected_revision,
                    value,
                },
            ) if expected_revision != 0 => self.write(
                DatabaseAccess::Update,
                record,
                records::Change::Update {
                    expected: expected_revision,
                    value,
                },
            ),
            (
                Access::Delete,
                Command::Delete {
                    record,
                    expected_revision,
                },
            ) => self.write(
                DatabaseAccess::Delete,
                record,
                records::Change::Delete {
                    expected: expected_revision,
                },
            ),
            (Access::Backup, Command::Backup(kind)) => {
                self.maintenance(DatabaseAccess::Backup, maintenance::Action::Backup(kind))
            }
            (Access::Restore, Command::Restore { unix_seconds }) => self.maintenance(
                DatabaseAccess::Restore,
                maintenance::Action::Restore(unix_seconds),
            ),
            _ => Reply::Denied,
        };
        send_sql_reply(
            &self.authority,
            caller,
            self.target,
            self.access,
            request.id,
            reply,
            &mut deliver,
        )
    }

    fn maintenance(
        &mut self,
        operation: DatabaseAccess,
        action: maintenance::Action,
    ) -> Reply<'static> {
        let admission = match approval::admit(
            &self.authority,
            self.caller,
            self.target,
            operation,
            Some(&self.audit),
        ) {
            Ok(admission) => admission,
            Err(error) => return admission_refusal(error),
        };
        let current = || require(&self.authority, self.caller, self.target, operation);
        let result = maintenance::run(&mut self.connection, self.target.resource, action, current);
        let (reply, outcome) = match result {
            maintenance::Outcome::Completed => (Reply::Completed, DatabaseWriteOutcome::Committed),
            maintenance::Outcome::Refused => (Reply::Failed, DatabaseWriteOutcome::Rejected),
            maintenance::Outcome::Unconfirmed => {
                (Reply::Unconfirmed, DatabaseWriteOutcome::Unconfirmed)
            }
        };
        approval::finish_write(Some(&self.audit), self.target, admission, outcome);
        reply
    }

    fn write(
        &mut self,
        operation: DatabaseAccess,
        record: RecordId,
        change: records::Change<'_>,
    ) -> Reply<'static> {
        let admission = match approval::admit(
            &self.authority,
            self.caller,
            self.target,
            operation,
            Some(&self.audit),
        ) {
            Ok(admission) => admission,
            Err(error) => return admission_refusal(error),
        };
        let current = || require(&self.authority, self.caller, self.target, operation);
        let result = records::write(
            &mut self.connection,
            &self.key,
            self.target.resource,
            record,
            change,
            current,
        );
        let (reply, outcome) = match result {
            records::Write::Committed(revision) => {
                (Reply::Written(revision), DatabaseWriteOutcome::Committed)
            }
            records::Write::Conflict => (Reply::Conflict, DatabaseWriteOutcome::Rejected),
            records::Write::Rejected => (Reply::Failed, DatabaseWriteOutcome::Rejected),
            records::Write::Unconfirmed => (Reply::Unconfirmed, DatabaseWriteOutcome::Unconfirmed),
        };
        approval::finish_write(Some(&self.audit), self.target, admission, outcome);
        reply
    }
}

fn send_sql_reply<T, E>(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    approved: Access,
    id: RequestId,
    reply: Reply<'_>,
    deliver: &mut impl FnMut(&[u8]) -> Result<T, E>,
) -> Result<T, DispatchError<E>> {
    if !matches!(
        reply,
        Reply::Active(_) | Reply::Written(_) | Reply::Completed
    ) {
        return send(id, reply, deliver);
    }
    if let Some(result) = authority
        .with_database_access(caller, target, |access| {
            (access == approved).then(|| send(id, reply, deliver))
        })
        .flatten()
    {
        return result;
    }
    let refusal = if matches!(reply, Reply::Active(_)) {
        Reply::Denied
    } else {
        Reply::Unconfirmed
    };
    send(id, refusal, deliver)
}

fn require(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    operation: DatabaseAccess,
) -> io::Result<()> {
    authority
        .require_database(caller, target, operation)
        .map_err(|_| io::ErrorKind::PermissionDenied.into())
}

fn admission_refusal(error: crate::auth::ledger::Error) -> Reply<'static> {
    match error {
        crate::auth::ledger::Error::Authority(coordinator::Error::Capacity) => Reply::Capacity,
        crate::auth::ledger::Error::Authority(_) => Reply::Denied,
        _ => Reply::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::software_authenticator::SoftwareAuthenticator, coordinator::ApprovalIntent,
        sessions::PresenceProfile,
    };
    use vault_core::{
        policy::{Grant, PrincipalId},
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::{ProfileId, ResourceId, VaultId};

    #[test]
    fn maintenance_requires_the_route_bound_control_version() {
        for access in [Access::Backup, Access::Restore] {
            assert_eq!(schema_probe(access), ("EXEC mexasafe.control_version", 3));
        }
        for access in [Access::Read, Access::Create, Access::Update, Access::Delete] {
            assert_eq!(schema_probe(access), ("EXEC mexasafe.gateway_version", 1));
        }
    }

    #[test]
    fn disconnecting_the_software_key_prevents_sql_confirmation() {
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 1,
            windows_session: 2,
            process_instance: [2; 16],
            profile: ProfileId([3; 16]),
        };
        let vault = VaultId([4; 16]);
        let resource = ResourceId([5; 16]);
        let credential = [6; 16];
        for (access, confirmation) in [
            (Access::Update, Reply::Written(2)),
            (Access::Backup, Reply::Completed),
            (Access::Restore, Reply::Completed),
        ] {
            let authority = Coordinator::new(
                [7; 8],
                1,
                vec![Grant {
                    principal: caller.principal,
                    vault,
                    resources: vec![resource],
                    operations: access.operations().to_vec(),
                }],
            );
            let mut key = SoftwareAuthenticator::new(
                RecipientIdentity {
                    vault,
                    principal: caller.principal,
                    record_id: credential,
                    key_id: [9; 16],
                    kind: RecipientKind::Credential,
                },
                "sql-qualification.test",
            );
            key.connect(&authority);
            let attempt = authority
                .begin_database_authentication(
                    u64::MAX,
                    ApprovalIntent {
                        execution: caller,
                        vault,
                        resources: vec![resource],
                        operations: access.operations().to_vec(),
                        credential,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                )
                .unwrap();
            let presence = key.observe(&authority, attempt.session);
            authority
                .activate(
                    attempt.session,
                    AuthenticationEvidence {
                        challenge: attempt.challenge,
                        credential,
                        execution: caller,
                        presence_profile: presence.profile,
                        presence_valid_until: presence.valid_until,
                    },
                )
                .unwrap();
            let target = DocumentTarget {
                session: attempt.session,
                vault,
                resource,
            };
            let id = RequestId([8; 16]);
            let check = |approved, reply, expected| {
                let mut count = 0;
                send_sql_reply(
                    &authority,
                    caller,
                    target,
                    approved,
                    id,
                    reply,
                    &mut |frame| {
                        count += 1;
                        assert!(
                            database::decode_reply(id, frame).is_ok_and(|reply| reply == expected)
                        );
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
                assert_eq!(count, 1);
            };

            check(access, confirmation, confirmation);
            check(Access::Create, confirmation, Reply::Unconfirmed);
            key.disconnect(&authority);
            assert!(key.try_observe(&authority, attempt.session).is_err());
            check(access, confirmation, Reply::Unconfirmed);
            check(access, Reply::Active(access), Reply::Denied);

            key.reinsert_fixture_key();
            assert!(key.try_observe(&authority, attempt.session).is_err());
            key.connect(&authority);
            check(access, confirmation, Reply::Unconfirmed);
            check(access, Reply::Active(access), Reply::Denied);
        }
    }
}
