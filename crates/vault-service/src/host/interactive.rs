//! Native session-state observations for approval and first activation.

use std::{
    mem::size_of,
    os::windows::io::{AsHandle, OwnedHandle},
    ptr::{addr_of, null_mut},
    sync::Arc,
};

use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive,
    WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows_sys::core::PWSTR;

use crate::{
    ipc::windows::{LaunchIdentity, with_impersonation},
    sessions::RevokeReason,
};

#[derive(Clone, Debug)]
pub(crate) struct InteractiveSession {
    id: u32,
    logon: i64,
    connected: i64,
    disconnected: i64,
    operator: Option<Arc<OwnedHandle>>,
}

impl InteractiveSession {
    pub(super) fn observe_operator(caller: &LaunchIdentity) -> Result<Self, RevokeReason> {
        let token = caller
            .token()
            .try_clone_to_owned()
            .map_err(|_| RevokeReason::LifecycleUncertain)?;
        let mut session = with_impersonation(token.as_handle(), || {
            Self::observe(caller.execution().windows_session)
        })
        .map_err(|_| RevokeReason::LifecycleUncertain)??;
        session.operator = Some(Arc::new(token));
        Ok(session)
    }

    pub(crate) fn observe(id: u32) -> Result<Self, RevokeReason> {
        if id == 0 {
            return Err(RevokeReason::LifecycleUncertain);
        }
        let mut raw = null_mut();
        let mut bytes = 0;
        // SAFETY: Windows owns the local service handle and allocates the
        // result. Both output slots are live through the synchronous call.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                id,
                WTSSessionInfoEx,
                &mut raw,
                &mut bytes,
            )
        };
        if ok == 0 {
            return Err(RevokeReason::LifecycleUncertain);
        }
        let buffer = SessionBuffer(raw);
        if buffer.0.is_null() || (bytes as usize) < size_of::<WTSINFOEXW>() {
            return Err(RevokeReason::LifecycleUncertain);
        }
        let info = buffer.0.cast::<WTSINFOEXW>();
        // SAFETY: the successful query supplied at least WTSINFOEXW bytes.
        // Read populated fields separately to avoid copying padding or names.
        unsafe {
            if addr_of!((*info).Level).read_unaligned() != 1 {
                return Err(RevokeReason::LifecycleUncertain);
            }
            let data = addr_of!((*info).Data.WTSInfoExLevel1);
            let stamp = Self {
                id: addr_of!((*data).SessionId).read_unaligned(),
                logon: addr_of!((*data).LogonTime).read_unaligned(),
                connected: addr_of!((*data).ConnectTime).read_unaligned(),
                disconnected: addr_of!((*data).DisconnectTime).read_unaligned(),
                operator: None,
            };
            stamp.require_unlocked(
                id,
                addr_of!((*data).SessionState).read_unaligned(),
                addr_of!((*data).SessionFlags).read_unaligned() as u32,
            )
        }
    }

    fn require_unlocked(self, expected: u32, state: i32, flags: u32) -> Result<Self, RevokeReason> {
        if self.id != expected || expected == 0 {
            return Err(RevokeReason::LifecycleUncertain);
        }
        if state != WTSActive {
            return Err(RevokeReason::SessionDisconnected);
        }
        match flags {
            WTS_SESSIONSTATE_LOCK => Err(RevokeReason::WorkstationLocked),
            WTS_SESSIONSTATE_UNLOCK if self.logon > 0 => Ok(self),
            _ => Err(RevokeReason::LifecycleUncertain),
        }
    }

    pub(crate) fn require_current(&self) -> Result<(), RevokeReason> {
        let observed = match &self.operator {
            Some(operator) => with_impersonation(operator.as_handle(), || Self::observe(self.id))
                .map_err(|_| RevokeReason::LifecycleUncertain)??,
            None => Self::observe(self.id)?,
        };
        self.compare(observed)
    }

    pub(super) fn logon_started(&self) -> i64 {
        self.logon
    }

    fn compare(&self, observed: Self) -> Result<(), RevokeReason> {
        if self.logon != observed.logon {
            return Err(RevokeReason::Logoff);
        }
        if (self.id, self.connected, self.disconnected)
            != (observed.id, observed.connected, observed.disconnected)
        {
            return Err(RevokeReason::SessionDisconnected);
        }
        Ok(())
    }
}

struct SessionBuffer(PWSTR);

impl Drop for SessionBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the successful WTS query owns this allocation.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::RemoteDesktop::{WTS_SESSIONSTATE_UNKNOWN, WTSDisconnected};

    #[test]
    fn only_the_expected_unlocked_active_session_is_eligible() {
        let stamp = InteractiveSession {
            id: 5,
            logon: 10,
            connected: 11,
            disconnected: 0,
            operator: None,
        };
        assert!(
            stamp
                .clone()
                .require_unlocked(5, WTSActive, WTS_SESSIONSTATE_UNLOCK)
                .is_ok()
        );
        assert_eq!(
            stamp
                .clone()
                .require_unlocked(6, WTSActive, WTS_SESSIONSTATE_UNLOCK)
                .unwrap_err(),
            RevokeReason::LifecycleUncertain
        );
        assert_eq!(
            stamp
                .clone()
                .require_unlocked(5, WTSActive, WTS_SESSIONSTATE_LOCK)
                .unwrap_err(),
            RevokeReason::WorkstationLocked
        );
        assert_eq!(
            stamp
                .clone()
                .require_unlocked(5, WTSActive, WTS_SESSIONSTATE_UNKNOWN)
                .unwrap_err(),
            RevokeReason::LifecycleUncertain
        );
        assert_eq!(
            stamp
                .clone()
                .require_unlocked(5, WTSDisconnected, WTS_SESSIONSTATE_UNLOCK)
                .unwrap_err(),
            RevokeReason::SessionDisconnected
        );
        assert_eq!(
            InteractiveSession { logon: 0, ..stamp }
                .require_unlocked(5, WTSActive, WTS_SESSIONSTATE_UNLOCK)
                .unwrap_err(),
            RevokeReason::LifecycleUncertain
        );
    }

    #[test]
    fn logoff_or_reconnect_invalidates_an_existing_observation() {
        let stamp = InteractiveSession {
            id: 5,
            logon: 10,
            connected: 11,
            disconnected: 0,
            operator: None,
        };
        assert_eq!(stamp.compare(stamp.clone()), Ok(()));
        assert_eq!(
            stamp.compare(InteractiveSession {
                logon: 15,
                ..stamp.clone()
            }),
            Err(RevokeReason::Logoff)
        );
        assert_eq!(
            stamp.compare(InteractiveSession {
                connected: 15,
                disconnected: 14,
                ..stamp.clone()
            }),
            Err(RevokeReason::SessionDisconnected)
        );
    }
}
