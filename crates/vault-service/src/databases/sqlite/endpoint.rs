//! Broker-side dispatch shared by qualified database connectors.

use vault_protocol::database::{self, Command, Reply};

use super::{Error, Gateway, Put};
use crate::{
    coordinator,
    databases::endpoint::{DispatchError, describe, send},
};

impl Gateway<'_> {
    /// Dispatch exactly one bounded request on the caller's pinned endpoint.
    /// Delivery must be immediate and may not re-enter authority.
    pub fn dispatch_frame<T, E>(
        &mut self,
        bytes: &[u8],
        deliver: impl FnMut(&[u8]) -> Result<T, E>,
    ) -> Result<T, DispatchError<E>> {
        self.dispatch_with_label(bytes, None, deliver)
    }

    pub(crate) fn dispatch_with_label<T, E>(
        &mut self,
        bytes: &[u8],
        label: Option<&str>,
        mut deliver: impl FnMut(&[u8]) -> Result<T, E>,
    ) -> Result<T, DispatchError<E>> {
        let request = database::decode_request(bytes).map_err(DispatchError::Frame)?;
        if request.session != self.target.session {
            return send(request.id, Reply::Denied, &mut deliver);
        }
        match request.command {
            Command::Describe => describe(
                self.authority,
                self.caller,
                self.target,
                request.id,
                label,
                &mut deliver,
            ),
            Command::Status => {
                let reply = self
                    .authority
                    .database_access(self.caller, self.target)
                    .map_or(Reply::Denied, Reply::Active);
                send(request.id, reply, &mut deliver)
            }
            Command::Lock => {
                let reply = self
                    .authority
                    .lock_database(self.caller, self.target)
                    .map_or(Reply::Denied, |()| Reply::Locked);
                send(request.id, reply, &mut deliver)
            }

            Command::Read(record) => match self.read(record, |row| {
                let reply = row.map_or(Reply::Missing, |row| Reply::Found {
                    revision: row.revision,
                    value: row.value,
                });
                send(request.id, reply, &mut deliver)
            }) {
                Ok(sent) => sent,
                Err(error) => send(request.id, refusal(error), &mut deliver),
            },
            Command::Put {
                record,
                expected_revision,
                value,
            } => match self.put(Put {
                id: record,
                expected_revision,
                value,
            }) {
                Ok(revision) => send(request.id, Reply::Written(revision), &mut deliver),
                Err(error) => send(request.id, refusal(error), &mut deliver),
            },
            Command::Delete { .. } | Command::Backup(_) | Command::Restore { .. } => {
                send(request.id, Reply::Denied, &mut deliver)
            }
        }
    }
}

fn refusal(error: Error) -> Reply<'static> {
    use vault_core::storage::sqlite;
    match error {
        Error::Authority(coordinator::Error::Capacity) | Error::Capacity => Reply::Capacity,
        Error::Authority(_) => Reply::Denied,
        Error::Conflict | Error::Store(sqlite::Error::Conflict) => Reply::Conflict,
        Error::Store(sqlite::Error::DurabilityUnknown(_)) => Reply::Unconfirmed,
        _ => Reply::Failed,
    }
}
