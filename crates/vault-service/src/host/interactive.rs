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
    last_input: i64,
    sampled_at: i64,
    folder_idle_minutes: Option<u32>,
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
                last_input: addr_of!((*data).LastInputTime).read_unaligned(),
                sampled_at: addr_of!((*data).CurrentTime).read_unaligned(),
                folder_idle_minutes: None,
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

    #[cfg(any(test, all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
    pub(super) fn for_local_folder(mut self, managed: bool) -> Self {
        self.folder_idle_minutes = Some(if managed { 5 } else { 15 });
        self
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
        if let Some(minutes) = self.folder_idle_minutes {
            // WTS reports both timestamps in 100 ns units for the same logon.
            // Polls and file writes must never extend the session.
            let input = observed.last_input;
            if input < 0
                || observed.sampled_at < self.sampled_at
                || observed.sampled_at < input
                || observed.sampled_at < observed.logon
                || input < self.last_input
            {
                return Err(RevokeReason::LifecycleUncertain);
            }
            // A physical console session reports 0 however active the user is,
            // so 0 means unknown, not idle. A time before this connection says
            // nothing about it either. The desktop, which runs inside the
            // session and can read its input, applies the limit there.
            let reported = input != 0 && input >= observed.connected;
            if reported && observed.sampled_at - input >= i64::from(minutes) * 60 * 10_000_000 {
                return Err(RevokeReason::FolderIdle { minutes });
            }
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
    fn folder_idle_expiry_uses_the_operator_session_without_a_desktop() {
        let start = InteractiveSession {
            id: 5,
            logon: 10,
            connected: 11,
            disconnected: 0,
            last_input: 20,
            sampled_at: 20,
            folder_idle_minutes: None,
            operator: None,
        };
        for (managed, minutes) in [(true, 5_u32), (false, 15)] {
            let watch = start.clone().for_local_folder(managed);
            let deadline = 20 + i64::from(minutes) * 60 * 10_000_000;
            let sample = |at, input| InteractiveSession {
                sampled_at: at,
                last_input: input,
                ..start.clone()
            };
            assert_eq!(watch.compare(sample(deadline - 1, 20)), Ok(()));
            assert_eq!(
                watch.compare(sample(deadline, 20)),
                Err(RevokeReason::FolderIdle { minutes })
            );
            assert_eq!(watch.compare(sample(deadline, deadline - 1)), Ok(()));
            assert_eq!(start.compare(sample(deadline, 20)), Ok(()));
            for invalid in [sample(19, 19), sample(30, 31), sample(30, 0)] {
                assert_eq!(
                    watch.compare(invalid),
                    Err(RevokeReason::LifecycleUncertain)
                );
            }
            // A console session reports no input time days after logon.
            let console = sample(20, 0).for_local_folder(managed);
            assert_eq!(console.compare(sample(deadline * 1000, 0)), Ok(()));
            // Input from before this connection is not evidence of idleness.
            let stale = sample(20, 5).for_local_folder(managed);
            assert_eq!(stale.compare(sample(deadline * 1000, 5)), Ok(()));
            // Reported input starts the limit even if it was unknown before.
            assert_eq!(
                console.compare(sample(deadline, 20)),
                Err(RevokeReason::FolderIdle { minutes })
            );
            assert_eq!(
                console.compare(sample(30, -1)),
                Err(RevokeReason::LifecycleUncertain)
            );
        }
    }

    #[test]
    fn only_the_expected_unlocked_active_session_is_eligible() {
        let stamp = InteractiveSession {
            id: 5,
            logon: 10,
            connected: 11,
            disconnected: 0,
            last_input: 0,
            sampled_at: 11,
            folder_idle_minutes: None,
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
            last_input: 0,
            sampled_at: 11,
            folder_idle_minutes: None,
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
