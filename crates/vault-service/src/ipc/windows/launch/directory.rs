//! Evaluate managed groups against a SID-based Authz context.

use std::{
    io,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, LUID},
    Security::Authorization::{
        AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_CLIENT_CONTEXT_HANDLE,
        AUTHZ_REQUIRE_S4U_LOGON, AUTHZ_RESOURCE_MANAGER_HANDLE, AUTHZ_RM_FLAG_NO_AUDIT,
        AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager,
        AuthzInitializeContextFromSid, AuthzInitializeResourceManager,
    },
};

use super::{NativeError, Sid, last_error};
use crate::{domain::ManagedGroup, windows_security::Descriptor};

struct ResourceManager(AUTHZ_RESOURCE_MANAGER_HANDLE);

impl Drop for ResourceManager {
    fn drop(&mut self) {
        // SAFETY: this guard owns a successfully initialized manager.
        unsafe { AuthzFreeResourceManager(self.0) };
    }
}

pub(super) struct Membership {
    context: ClientContext,
    _manager: ResourceManager,
}

impl Membership {
    pub(super) fn query(user: &Sid) -> Result<Self, NativeError> {
        Self::initialize(user, AUTHZ_REQUIRE_S4U_LOGON)
    }

    fn initialize(user: &Sid, flags: u32) -> Result<Self, NativeError> {
        let mut manager = null_mut();
        // SAFETY: the output is writable. No callbacks or borrowed names
        // are retained by the resource manager.
        if unsafe {
            AuthzInitializeResourceManager(
                AUTHZ_RM_FLAG_NO_AUDIT,
                None,
                None,
                None,
                null(),
                &mut manager,
            )
        } == 0
        {
            return Err(last_error());
        }
        if manager.is_null() {
            return Err(NativeError::InvalidToken);
        }
        let manager = ResourceManager(manager);
        let mut sid = [0u32; 17];
        for (word, bytes) in sid.iter_mut().zip(user.0.as_chunks::<4>().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        let mut context = null_mut();
        // SAFETY: the aligned SID came from a validated Windows token. The
        // manager and all inputs stay live while Authz initializes the context.
        if unsafe {
            AuthzInitializeContextFromSid(
                flags,
                sid.as_mut_ptr().cast(),
                manager.0,
                null(),
                LUID::default(),
                null(),
                &mut context,
            )
        } == 0
        {
            return Err(last_error());
        }
        if context.is_null() {
            return Err(NativeError::InvalidToken);
        }
        Ok(Self {
            context: ClientContext(context),
            _manager: manager,
        })
    }

    pub(super) fn contains(&self, group: ManagedGroup) -> Result<bool, NativeError> {
        self.context.contains(group)
    }
}

struct ClientContext(AUTHZ_CLIENT_CONTEXT_HANDLE);

impl ClientContext {
    fn contains(&self, group: ManagedGroup) -> Result<bool, NativeError> {
        // Ask for one private bit granted solely to the exact group. Authz
        // applies its enabled, deny-only, and restricted-token semantics.
        let descriptor = Descriptor::parse(&format!("O:SYG:SYD:P(A;;0x1;;;{})", group.to_sddl()))
            .map_err(NativeError::Windows)?;
        let request = AUTHZ_ACCESS_REQUEST {
            DesiredAccess: 1,
            ..Default::default()
        };
        let mut granted = 0;
        let mut status = 0;
        let mut reply = AUTHZ_ACCESS_REPLY {
            ResultListLength: 1,
            GrantedAccessMask: &mut granted,
            Error: &mut status,
            ..Default::default()
        };
        // SAFETY: the context, descriptor, and single-element buffers are
        // live for the check. No cached result handle is requested.
        if unsafe {
            AuthzAccessCheck(
                0,
                self.0,
                &request,
                null_mut(),
                descriptor.as_raw(),
                null(),
                0,
                &mut reply,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        match status {
            ERROR_SUCCESS => Ok(granted == 1),
            ERROR_ACCESS_DENIED => Ok(false),
            error => Err(NativeError::Windows(io::Error::from_raw_os_error(
                error as i32,
            ))),
        }
    }
}

impl Drop for ClientContext {
    fn drop(&mut self) {
        // SAFETY: this guard owns a successfully initialized context.
        unsafe { AuthzFreeContext(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ManagedDomain;
    use windows_sys::Win32::{
        Security::{
            Authorization::{AUTHZ_SKIP_TOKEN_GROUPS, AuthzAddSidsToContext},
            SID_AND_ATTRIBUTES,
        },
        System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY},
    };

    #[test]
    fn authz_membership_respects_enabled_and_deny_only_group_attributes() {
        let domain = ManagedDomain::parse("S-1-5-21-101-102-103").unwrap();
        let user = domain
            .group("S-1-5-21-101-102-103-1001")
            .unwrap()
            .native_sid();
        let bytes: Vec<_> = user.into_iter().flat_map(u32::to_ne_bytes).collect();
        let user = super::super::super::normalize_sid(&bytes).unwrap();
        let membership = Membership::initialize(&user, AUTHZ_SKIP_TOKEN_GROUPS).unwrap();
        let readers = domain.group("S-1-5-21-101-102-103-1101").unwrap();
        let editors = domain.group("S-1-5-21-101-102-103-1102").unwrap();
        let mut reader_sid = readers.native_sid();
        let mut editor_sid = editors.native_sid();
        let groups = [
            SID_AND_ATTRIBUTES {
                Sid: reader_sid.as_mut_ptr().cast(),
                Attributes: SE_GROUP_ENABLED as u32,
            },
            SID_AND_ATTRIBUTES {
                Sid: editor_sid.as_mut_ptr().cast(),
                Attributes: SE_GROUP_USE_FOR_DENY_ONLY as u32,
            },
        ];
        let mut context = null_mut();
        // SAFETY: the group and SID buffers, original context, and output
        // remain live while Authz creates a new context with the added groups.
        assert_ne!(
            unsafe {
                AuthzAddSidsToContext(
                    membership.context.0,
                    groups.as_ptr(),
                    groups.len() as u32,
                    null(),
                    0,
                    &mut context,
                )
            },
            0
        );
        assert!(!context.is_null());
        let context = ClientContext(context);
        assert!(context.contains(readers).unwrap());
        assert!(!context.contains(editors).unwrap());
    }
}
