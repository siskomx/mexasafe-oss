//! Read the configured domain's administrator membership from an authenticated controller.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    io,
    ptr::{NonNull, null, null_mut},
    slice,
};

use vault_protocol::{broker::managed_review::Row, prompt};
use windows_sys::Win32::Networking::Ldap::{
    LDAP, LDAP_AUTH_OTHERKIND, LDAP_BERVAL, LDAP_OPT_AUTO_RECONNECT, LDAP_OPT_PROTOCOL_VERSION,
    LDAP_OPT_REFERRALS, LDAP_OPT_SEND_TIMEOUT, LDAP_OPT_TIMELIMIT, LDAP_SCOPE_BASE,
    LDAP_SCOPE_SUBTREE, LDAP_SERVER_DOMAIN_SCOPE_OID_W, LDAP_SSL_PORT, LDAP_SUCCESS, LDAP_TIMEVAL,
    LDAP_VERSION3, LDAPControlW, LDAPMessage,
    ldap_bind_sW, ldap_connect, ldap_count_entries, ldap_count_references, ldap_first_entry,
    ldap_get_values_lenW, ldap_msgfree, ldap_next_entry, ldap_search_ext_sW, ldap_set_optionW,
    ldap_sslinitW, ldap_unbind, ldap_value_free_len,
};

use super::DirectoryReview;

// The Windows SDK defines LDAP_AUTH_NEGOTIATE as (LDAP_AUTH_OTHERKIND | 0x0400).
const AUTH_NEGOTIATE: u32 = LDAP_AUTH_OTHERKIND as u32 | 0x0400;
const DOMAIN_ADMINS_RID: u32 = 512;
const MAX_DIRECTORY_ROWS: u32 = 512;
const TIMEOUT_SECONDS: u32 = 2;

pub(crate) fn administrators(configuration: &DirectoryReview) -> io::Result<Vec<Row>> {
    let session = Session::bind(&configuration.host)?;
    let root = session.search(
        "",
        LDAP_SCOPE_BASE,
        "(objectClass=*)",
        &["defaultNamingContext"],
        1,
    )?;
    let base = root.one()?.attribute("defaultNamingContext", 4096)?;
    let base = std::str::from_utf8(&base).map_err(|_| invalid_result())?;
    if base.is_empty() || base.contains('\0') {
        return Err(invalid_result());
    }
    let domain = session.search(
        base,
        LDAP_SCOPE_BASE,
        "(objectClass=domainDNS)",
        &["objectSid"],
        1,
    )?;
    let expected_sid = configuration.domain.sid_bytes();
    if domain.one()?.attribute("objectSid", 28)? != expected_sid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut account_prefix = expected_sid;
    account_prefix[1] = 5;
    let mut group_sid = account_prefix.to_vec();
    group_sid.extend(DOMAIN_ADMINS_RID.to_le_bytes());
    let group = session.search(
        base,
        LDAP_SCOPE_SUBTREE,
        &format!("(&(objectClass=group)(objectSid={}))", escaped(&group_sid)),
        &["distinguishedName"],
        1,
    )?;
    let group_dn = group.one()?.attribute("distinguishedName", 4096)?;
    // Active Directory omits a user's primary group from memberOf.
    let membership = membership_filter(&group_dn)?;
    let nested = session.search(
        base,
        LDAP_SCOPE_SUBTREE,
        &format!("(&(objectClass=group){membership})"),
        &["objectSid"],
        MAX_DIRECTORY_ROWS,
    )?;
    let mut primary_groups = BTreeSet::from([DOMAIN_ADMINS_RID]);
    for entry in nested.entries()? {
        let sid = entry.attribute("objectSid", 28)?;
        primary_groups.insert(in_domain_rid(&account_prefix, &sid)?);
    }
    let filter = administrator_filter(&membership, &primary_groups);
    let entries = session.search(
        base,
        LDAP_SCOPE_SUBTREE,
        &filter,
        &["objectGUID", "objectSid", "sAMAccountName"],
        MAX_DIRECTORY_ROWS,
    )?;
    let mut rows = BTreeMap::new();
    for entry in entries.entries()? {
        let sid = entry.attribute("objectSid", 28)?;
        let object_id = entry
            .attribute("objectGUID", 16)?
            .try_into()
            .map_err(|_| invalid_result())?;
        let account = String::from_utf8(entry.attribute("sAMAccountName", 255)?)
            .map_err(|_| invalid_result())?;
        let row = checked_administrator(&account_prefix, &sid, object_id, account)?;
        if rows.insert(object_id, row).is_some() {
            return Err(invalid_result());
        }
    }
    Ok(rows.into_values().collect())
}

fn membership_filter(group_dn: &[u8]) -> io::Result<String> {
    let group_dn = std::str::from_utf8(group_dn).map_err(|_| invalid_result())?;
    if group_dn.is_empty() {
        return Err(invalid_result());
    }
    // Preserve the DN syntax for AD's transitive match and escape filter metacharacters.
    let mut filter = String::from("(memberOf:1.2.840.113556.1.4.1941:=");
    for character in group_dn.chars() {
        match character {
            '\0' => filter.push_str(r"\00"),
            '*' => filter.push_str(r"\2a"),
            '(' => filter.push_str(r"\28"),
            ')' => filter.push_str(r"\29"),
            '\\' => filter.push_str(r"\5c"),
            _ => filter.push(character),
        }
    }
    filter.push(')');
    Ok(filter)
}

fn administrator_filter(membership: &str, primary_groups: &BTreeSet<u32>) -> String {
    use std::fmt::Write;

    let mut filter = format!("(&(objectCategory=person)(objectClass=user)(|{membership}");
    for rid in primary_groups {
        let _ = write!(filter, "(primaryGroupID={rid})");
    }
    filter.push_str("))");
    filter
}

fn in_domain_rid(prefix: &[u8; 24], sid: &[u8]) -> io::Result<u32> {
    let rid = sid.strip_prefix(prefix).ok_or_else(invalid_result)?;
    let rid = u32::from_le_bytes(rid.try_into().map_err(|_| invalid_result())?);
    if rid == 0 {
        return Err(invalid_result());
    }
    Ok(rid)
}

fn checked_administrator(
    prefix: &[u8; 24],
    sid: &[u8],
    object_id: [u8; 16],
    account: String,
) -> io::Result<Row> {
    in_domain_rid(prefix, sid)?;
    if object_id == [0; 16] || prompt::validate_label(&account).is_err() {
        return Err(invalid_result());
    }
    Ok(Row::Administrator { object_id, account })
}

fn invalid_result() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn escaped(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut filter = String::with_capacity(bytes.len() * 3);
    for byte in bytes {
        let _ = write!(filter, "\\{byte:02x}");
    }
    filter
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(status: u32) -> io::Result<()> {
    if status == LDAP_SUCCESS as u32 {
        Ok(())
    } else {
        Err(io::Error::other(format!("LDAP status {status:#x}")))
    }
}

fn timeout() -> LDAP_TIMEVAL {
    LDAP_TIMEVAL {
        tv_sec: TIMEOUT_SECONDS as i32,
        tv_usec: 0,
    }
}

fn domain_scope_control(scope: u32) -> Option<LDAPControlW> {
    (scope == LDAP_SCOPE_SUBTREE).then_some(LDAPControlW {
        ldctl_oid: LDAP_SERVER_DOMAIN_SCOPE_OID_W.cast_mut(),
        ldctl_value: LDAP_BERVAL {
            bv_len: 0,
            bv_val: null_mut(),
        },
        // Require the server to limit a domain-root search to one naming context.
        ldctl_iscritical: true,
    })
}

struct Session(NonNull<LDAP>);

impl Session {
    fn bind(host: &str) -> io::Result<Self> {
        let host = wide(host);
        // SAFETY: the terminated DNS name lives through initialization. WLDAP32 uses
        // Schannel's server certificate validation. No certificate callback overrides it.
        let session = Self(
            NonNull::new(unsafe { ldap_sslinitW(host.as_ptr(), LDAP_SSL_PORT, 1) })
                .ok_or(io::ErrorKind::ConnectionRefused)?,
        );
        let ld = session.0.as_ptr();
        let seconds = TIMEOUT_SECONDS;
        // SAFETY: options are set before bind on this private session. NULL is
        // LDAP_OPT_OFF for referrals. Other options take a pointer to ULONG.
        unsafe {
            check(ldap_set_optionW(ld, LDAP_OPT_REFERRALS as i32, null()))?;
            check(ldap_set_optionW(ld, LDAP_OPT_AUTO_RECONNECT as i32, null()))?;
            check(ldap_set_optionW(
                ld,
                LDAP_OPT_PROTOCOL_VERSION as i32,
                (&LDAP_VERSION3 as *const u32).cast::<c_void>(),
            ))?;
            check(ldap_set_optionW(
                ld,
                LDAP_OPT_TIMELIMIT as i32,
                (&seconds as *const u32).cast::<c_void>(),
            ))?;
            check(ldap_set_optionW(
                ld,
                LDAP_OPT_SEND_TIMEOUT as i32,
                (&seconds as *const u32).cast::<c_void>(),
            ))?;
            check(ldap_connect(ld, &mut timeout()))?;
            check(ldap_bind_sW(ld, null(), null(), AUTH_NEGOTIATE))?;
        }
        Ok(session)
    }

    fn search(
        &self,
        base: &str,
        scope: u32,
        filter: &str,
        attributes: &[&str],
        limit: u32,
    ) -> io::Result<Results<'_>> {
        let base = wide(base);
        let filter = wide(filter);
        let names: Vec<_> = attributes.iter().map(|name| wide(name)).collect();
        let names: Vec<_> = names
            .iter()
            .map(|name| name.as_ptr())
            .chain([null()])
            .collect();
        let domain_scope = domain_scope_control(scope);
        let controls = domain_scope
            .as_ref()
            .map(|control| [std::ptr::from_ref(control), null()]);
        let mut message = null_mut();
        // SAFETY: the strings and terminated pointer tables remain live until
        // the synchronous call returns. WinLDAP reads the control and its OID.
        let result = unsafe {
            ldap_search_ext_sW(
                self.0.as_ptr(),
                base.as_ptr(),
                scope,
                filter.as_ptr(),
                names.as_ptr(),
                0,
                controls.as_ref().map_or(null(), |list| list.as_ptr()),
                null(),
                &mut timeout(),
                limit,
                &mut message,
            )
        };
        let reply = NonNull::new(message).map(|message| Results {
            session: self,
            message,
            limit,
        });
        check(result)?;
        reply.ok_or_else(invalid_result)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner and all borrowed results are gone.
        unsafe {
            ldap_unbind(self.0.as_ptr());
        }
    }
}

struct Results<'a> {
    session: &'a Session,
    message: NonNull<LDAPMessage>,
    limit: u32,
}

impl Results<'_> {
    fn entries(&self) -> io::Result<Vec<Entry<'_>>> {
        let session = self.session;
        // SAFETY: the LDAP message is owned and borrowed entries cannot outlive it.
        let (count, referrals) = unsafe {
            (
                ldap_count_entries(session.0.as_ptr(), self.message.as_ptr()),
                ldap_count_references(session.0.as_ptr(), self.message.as_ptr()),
            )
        };
        if count > self.limit || referrals != 0 {
            return Err(invalid_result());
        }
        let mut rows = Vec::with_capacity(count as usize);
        // SAFETY: the result is live and belongs to this session.
        let mut next = unsafe { ldap_first_entry(session.0.as_ptr(), self.message.as_ptr()) };
        for _ in 0..count {
            let message = NonNull::new(next).ok_or_else(invalid_result)?;
            rows.push(Entry {
                _results: self,
                message,
            });
            // SAFETY: this entry is borrowed from the still-live result.
            next = unsafe { ldap_next_entry(session.0.as_ptr(), message.as_ptr()) };
        }
        if !next.is_null() {
            return Err(invalid_result());
        }
        Ok(rows)
    }

    fn one(&self) -> io::Result<Entry<'_>> {
        let mut entries = self.entries()?.into_iter();
        let entry = entries.next().ok_or_else(invalid_result)?;
        if entries.next().is_some() {
            return Err(invalid_result());
        }
        Ok(entry)
    }
}

impl Drop for Results<'_> {
    fn drop(&mut self) {
        // SAFETY: this result owns the message and all entry borrows have ended.
        unsafe {
            ldap_msgfree(self.message.as_ptr());
        }
    }
}

struct Entry<'a> {
    _results: &'a Results<'a>,
    message: NonNull<LDAPMessage>,
}

impl Entry<'_> {
    fn attribute(&self, name: &str, maximum: usize) -> io::Result<Vec<u8>> {
        let name = wide(name);
        // SAFETY: session, entry and terminated name remain live for the call.
        let values = unsafe {
            ldap_get_values_lenW(
                self._results.session.0.as_ptr(),
                self.message.as_ptr(),
                name.as_ptr(),
            )
        };
        let values = Values(NonNull::new(values).ok_or_else(invalid_result)?);
        // SAFETY: WLDAP32 returns a NULL-terminated array of readable berval pointers.
        let value = unsafe {
            let first = *values.0.as_ptr();
            if first.is_null() || !(*values.0.as_ptr().add(1)).is_null() {
                return Err(invalid_result());
            }
            &*first
        };
        let length = value.bv_len as usize;
        if length == 0 || length > maximum || value.bv_val.is_null() {
            return Err(invalid_result());
        }
        // SAFETY: the native values allocation contains the validated length and
        // remains live until the copied value returns.
        Ok(unsafe { slice::from_raw_parts(value.bv_val.cast::<u8>(), length) }.to_vec())
    }
}

struct Values(NonNull<*mut LDAP_BERVAL>);

impl Drop for Values {
    fn drop(&mut self) {
        // SAFETY: WLDAP32 allocated this array with ldap_get_values_lenW.
        unsafe {
            ldap_value_free_len(self.0.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtree_search_requires_one_naming_context() {
        assert!(domain_scope_control(LDAP_SCOPE_BASE).is_none());
        let control = domain_scope_control(LDAP_SCOPE_SUBTREE).unwrap();
        let expected_oid = wide("1.2.840.113556.1.4.1339");
        // SAFETY: the control points to the static, terminated UTF-16 OID.
        let actual_oid = unsafe { slice::from_raw_parts(control.ldctl_oid, expected_oid.len()) };
        assert_eq!(actual_oid, expected_oid);
        assert!(control.ldctl_iscritical);
        assert_eq!(control.ldctl_value.bv_len, 0);
        assert!(control.ldctl_value.bv_val.is_null());
    }

    #[test]
    fn administrator_result_requires_an_exact_domain_and_plain_label() {
        let domain = DirectoryReview::new("dc.test.invalid", "S-1-5-21-1-2-3").unwrap();
        let mut prefix = domain.domain.sid_bytes();
        prefix[1] = 5;
        let mut sid = prefix.to_vec();
        sid.extend(1001u32.to_le_bytes());
        assert!(checked_administrator(&prefix, &sid, [7; 16], "operator".to_owned()).is_ok());
        assert!(checked_administrator(&prefix, &sid, [7; 16], "admin\nother".to_owned()).is_err());
        sid[12] ^= 1;
        assert!(checked_administrator(&prefix, &sid, [7; 16], "operator".to_owned()).is_err());
        assert_eq!(escaped(b"*)\\("), "\\2a\\29\\5c\\28");
    }

    #[test]
    fn ldap_membership_filter_preserves_the_dn_and_escapes_filter_characters() {
        let group_dn = "CN=Équipe (Ops)*\\, East\0,OU=Groups,DC=mexasafe,DC=test";
        assert_eq!(
            membership_filter(group_dn.as_bytes()).unwrap(),
            r"(memberOf:1.2.840.113556.1.4.1941:=CN=Équipe \28Ops\29\2a\5c, East\00,OU=Groups,DC=mexasafe,DC=test)",
        );
        assert!(membership_filter(&[0xff]).is_err());
        assert!(membership_filter(b"").is_err());
    }

    #[test]
    fn administrator_filter_includes_primary_members_of_nested_groups() {
        let membership = "(memberOf:1.2.840.113556.1.4.1941:=\\61)";
        let group_rids = BTreeSet::from([DOMAIN_ADMINS_RID, 1001, 1002]);
        assert_eq!(
            administrator_filter(membership, &group_rids),
            "(&(objectCategory=person)(objectClass=user)(|(memberOf:1.2.840.113556.1.4.1941:=\\61)(primaryGroupID=512)(primaryGroupID=1001)(primaryGroupID=1002)))",
        );
    }

    #[test]
    fn nested_group_rids_require_the_exact_domain_and_valid_sid_length() {
        let domain = DirectoryReview::new("dc.test.invalid", "S-1-5-21-1-2-3").unwrap();
        let mut prefix = domain.domain.sid_bytes();
        prefix[1] = 5;
        let mut sid = prefix.to_vec();
        sid.extend(1001u32.to_le_bytes());
        assert_eq!(in_domain_rid(&prefix, &sid).unwrap(), 1001);
        assert!(in_domain_rid(&prefix, &sid[..27]).is_err());
        sid[12] ^= 1;
        assert!(in_domain_rid(&prefix, &sid).is_err());
        sid[12] ^= 1;
        sid[24..].fill(0);
        assert!(in_domain_rid(&prefix, &sid).is_err());
    }
}
