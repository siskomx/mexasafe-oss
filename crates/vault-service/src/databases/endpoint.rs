//! Build bounded, zeroized replies for the process-pinned database endpoint.

use vault_protocol::{
    RequestId,
    database::{self, MAX_REPLY_BYTES, Reply},
    wire,
};
use zeroize::Zeroizing;

use crate::{
    coordinator::{Coordinator, DocumentTarget},
    sessions::ExecutionIdentity,
};

#[derive(Debug)]
pub enum DispatchError<E> {
    Frame(wire::DecodeError),
    Delivery(E),
}

pub(super) fn describe<T, E>(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    id: RequestId,
    label: Option<&str>,
    deliver: &mut impl FnMut(&[u8]) -> Result<T, E>,
) -> Result<T, DispatchError<E>> {
    if let Some(label) = label
        && let Some(result) = authority.with_database_access(caller, target, |access| {
            send(
                id,
                Reply::Described {
                    access,
                    resource: target.resource,
                    label,
                },
                deliver,
            )
        })
    {
        return result;
    }
    send(id, Reply::Denied, deliver)
}

pub(super) fn send<T, E>(
    id: RequestId,
    reply: Reply<'_>,
    deliver: &mut impl FnMut(&[u8]) -> Result<T, E>,
) -> Result<T, DispatchError<E>> {
    let mut frame = Zeroizing::new([0; MAX_REPLY_BYTES]);
    let used = database::encode_reply(id, reply, &mut frame).map_err(DispatchError::Frame)?;
    deliver(&frame[..used]).map_err(DispatchError::Delivery)
}
