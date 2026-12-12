//! Dispatch the bounded connector protocol through the approved remote session.

use vault_protocol::database::{self, Command, Reply};

use crate::{coordinator, sessions::ExecutionIdentity};

use super::{Error, Gateway, Put};
use crate::databases::endpoint::{DispatchError, describe, send};

impl Gateway<'_> {
    pub async fn dispatch_frame<T, E>(
        &mut self,
        caller: ExecutionIdentity,
        bytes: &[u8],
        deliver: impl FnMut(&[u8]) -> Result<T, E>,
    ) -> Result<T, DispatchError<E>> {
        self.dispatch_with_label(caller, bytes, None, deliver).await
    }

    pub(crate) async fn dispatch_with_label<T, E>(
        &mut self,
        caller: ExecutionIdentity,
        bytes: &[u8],
        label: Option<&str>,
        mut deliver: impl FnMut(&[u8]) -> Result<T, E>,
    ) -> Result<T, DispatchError<E>> {
        let request = database::decode_request(bytes).map_err(DispatchError::Frame)?;
        if request.session != self.target.session || caller != self.caller {
            return send(request.id, Reply::Denied, &mut deliver);
        }
        match request.command {
            Command::Describe => describe(
                &self.authority,
                caller,
                self.target,
                request.id,
                label,
                &mut deliver,
            ),
            Command::Status => {
                let reply = self
                    .authority
                    .database_access(caller, self.target)
                    .map_or(Reply::Denied, Reply::Active);
                send(request.id, reply, &mut deliver)
            }
            Command::Lock => {
                let reply = self
                    .authority
                    .lock_database(caller, self.target)
                    .map_or(Reply::Denied, |()| Reply::Locked);
                send(request.id, reply, &mut deliver)
            }
            Command::Read(record) => match self
                .read(record, |row| {
                    let reply = row.map_or(Reply::Missing, |row| Reply::Found {
                        revision: row.revision,
                        value: row.value,
                    });
                    send(request.id, reply, &mut deliver)
                })
                .await
            {
                Ok(sent) => sent,
                Err(error) => send(request.id, refusal(error), &mut deliver),
            },
            Command::Put {
                record,
                expected_revision,
                value,
            } => {
                let reply = self
                    .put(Put {
                        id: record,
                        expected_revision,
                        value,
                    })
                    .await
                    .map_or_else(refusal, Reply::Written);
                send(request.id, reply, &mut deliver)
            }
            Command::Delete { .. } | Command::Backup(_) | Command::Restore { .. } => {
                send(request.id, Reply::Denied, &mut deliver)
            }
        }
    }
}

fn refusal(error: Error) -> Reply<'static> {
    match error {
        Error::Authority(coordinator::Error::Capacity) | Error::Capacity => Reply::Capacity,
        Error::Authority(_) => Reply::Denied,
        Error::Conflict => Reply::Conflict,
        Error::Unconfirmed => Reply::Unconfirmed,
        _ => Reply::Failed,
    }
}
