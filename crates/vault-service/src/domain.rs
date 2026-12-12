//! Exact SID bindings for a managed Windows domain.

use vault_core::policy::{Grant, PrincipalId};
use vault_protocol::{Operation, ResourceId, VaultId};

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) mod directory;

#[derive(Clone, Debug)]
pub(crate) struct DirectoryReview {
    pub(crate) host: String,
    pub(crate) domain: ManagedDomain,
}

impl DirectoryReview {
    pub(crate) fn new(host: &str, sid: &str) -> Option<Self> {
        let valid = host.len() <= 253
            && host.contains('.')
            && host.parse::<std::net::IpAddr>().is_err()
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        if !valid {
            return None;
        }
        Some(Self {
            host: host.to_ascii_lowercase(),
            domain: ManagedDomain::parse(sid)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedDomain([u32; 3]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedGroup {
    domain: ManagedDomain,
    rid: u32,
}

/// Protected document policy. Management and recovery retain separate authority.
#[derive(Clone, Copy)]
pub struct ManagedDocumentGrant {
    group: ManagedGroup,
    vault: VaultId,
    resource: ResourceId,
    operation: Operation,
}

impl ManagedDocumentGrant {
    pub fn new(
        group: ManagedGroup,
        vault: VaultId,
        resource: ResourceId,
        operation: Operation,
    ) -> Option<Self> {
        (vault.0 != [0; 16]
            && resource.0 != [0; 16]
            && matches!(
                operation,
                Operation::BrowseMetadata | Operation::View | Operation::Edit
            ))
        .then_some(Self {
            group,
            vault,
            resource,
            operation,
        })
    }

    pub(crate) fn target(&self) -> (VaultId, ResourceId) {
        (self.vault, self.resource)
    }

    #[cfg(windows)]
    pub(crate) fn operation(&self) -> Operation {
        self.operation
    }

    #[cfg(windows)]
    pub(crate) fn group(&self) -> ManagedGroup {
        self.group
    }

    pub(crate) fn grant_for(self, principal: PrincipalId) -> Grant {
        Grant {
            principal,
            vault: self.vault,
            resources: vec![self.resource],
            operations: vec![self.operation],
        }
    }

    #[cfg(windows)]
    pub(crate) fn applies_to_open(
        &self,
        account_sid: &str,
        target: (VaultId, ResourceId),
        operation: Operation,
    ) -> bool {
        self.applies_to(account_sid, target.0, Some(target.1)) && self.operation == operation
    }

    #[cfg(windows)]
    pub(crate) fn applies_to(
        &self,
        account_sid: &str,
        vault: VaultId,
        resource: Option<ResourceId>,
    ) -> bool {
        self.vault == vault
            && resource.is_none_or(|resource| resource == self.resource)
            && self.group.applies_to_account(account_sid)
    }
}

/// The provider checks enabled membership for the verified account.
/// A provider error discards the complete result.
#[cfg(test)]
pub(crate) fn document_grants<E>(
    policy: &[ManagedDocumentGrant],
    principal: PrincipalId,
    account_sid: &str,
    enabled: impl FnMut(ManagedGroup) -> Result<bool, E>,
) -> Result<Vec<Grant>, E> {
    Ok(matching_document_rules(policy, account_sid, enabled)?
        .into_iter()
        .map(|rule| rule.grant_for(principal))
        .collect())
}

pub(crate) fn matching_document_rules<E>(
    policy: &[ManagedDocumentGrant],
    account_sid: &str,
    mut enabled: impl FnMut(ManagedGroup) -> Result<bool, E>,
) -> Result<Vec<ManagedDocumentGrant>, E> {
    let mut rules = Vec::new();
    for &rule in policy {
        if rule.group.applies_to_account(account_sid) && enabled(rule.group)? {
            rules.push(rule);
        }
    }
    Ok(rules)
}

pub(crate) fn file_edit_access(
    rules: &[ManagedDocumentGrant],
    target: (VaultId, ResourceId),
) -> Option<bool> {
    let allows = |operation| {
        rules
            .iter()
            .any(|rule| rule.target() == target && rule.operation == operation)
    };
    allows(Operation::View).then(|| allows(Operation::Edit))
}

impl ManagedDomain {
    /// Parse the domain SID independently obtained during admin provisioning.
    pub fn parse(sid: &str) -> Option<Self> {
        Some(Self(subauthorities(sid)?))
    }

    #[cfg(windows)]
    pub(crate) fn sid_bytes(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..12].copy_from_slice(&[1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
        for (part, value) in bytes[12..].chunks_exact_mut(4).zip(self.0) {
            part.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub fn group(self, sid: &str) -> Option<ManagedGroup> {
        let [first, second, third, rid] = subauthorities(sid)?;
        (self.0 == [first, second, third] && rid != 0).then_some(ManagedGroup { domain: self, rid })
    }
}

impl ManagedGroup {
    fn applies_to_account(self, account_sid: &str) -> bool {
        self.domain
            .group(account_sid)
            .is_some_and(|account| account != self)
    }

    #[cfg(windows)]
    pub(crate) fn to_sddl(self) -> String {
        let [first, second, third] = self.domain.0;
        format!("S-1-5-21-{first}-{second}-{third}-{}", self.rid)
    }

    #[cfg(windows)]
    pub(crate) fn native_sid(self) -> [u32; 7] {
        let [first, second, third] = self.domain.0;
        // SID revision 1, five subauthorities, identifier authority 5.
        [
            u32::from_ne_bytes([1, 5, 0, 0]),
            u32::from_ne_bytes([0, 0, 0, 5]),
            21u32.to_le(),
            first.to_le(),
            second.to_le(),
            third.to_le(),
            self.rid.to_le(),
        ]
    }
}

fn subauthorities<const N: usize>(sid: &str) -> Option<[u32; N]> {
    let mut fields = sid.strip_prefix("S-1-5-21-")?.split('-');
    let mut values = [0; N];
    for output in &mut values {
        let field = fields.next()?;
        if field.is_empty()
            || field.len() > 10
            || !field.bytes().all(|byte| byte.is_ascii_digit())
            || (field.len() > 1 && field.starts_with('0'))
        {
            return None;
        }
        *output = field.parse().ok()?;
    }
    fields.next().is_none().then_some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_rechecks_the_same_groups_and_the_exact_file() {
        let domain = ManagedDomain::parse("S-1-5-21-101-102-103").unwrap();
        let viewer = domain.group("S-1-5-21-101-102-103-1101").unwrap();
        let other_viewer = domain.group("S-1-5-21-101-102-103-1102").unwrap();
        let editor = domain.group("S-1-5-21-101-102-103-1103").unwrap();
        let account = "S-1-5-21-101-102-103-1104";
        let vault = VaultId([1; 16]);
        let file = ResourceId([2; 16]);
        let other_file = ResourceId([3; 16]);
        let rule = |group, file, operation| {
            ManagedDocumentGrant::new(group, vault, file, operation).unwrap()
        };
        let policy = [
            rule(viewer, file, Operation::View),
            rule(other_viewer, file, Operation::View),
            rule(editor, file, Operation::Edit),
            rule(editor, other_file, Operation::View),
        ];
        let directory =
            matching_document_rules(&policy, account, |group| Ok::<_, ()>(group != other_viewer))
                .unwrap();
        let still_enabled =
            matching_document_rules(&directory, account, |group| Ok::<_, ()>(group != viewer))
                .unwrap();
        assert_eq!(file_edit_access(&still_enabled, (vault, file)), None);
        assert_eq!(
            file_edit_access(&still_enabled, (vault, other_file)),
            Some(false)
        );
        assert_eq!(file_edit_access(&directory, (vault, file)), Some(true));
    }

    #[test]
    fn domain_policy_binds_only_exact_canonical_sids() {
        let domain = ManagedDomain::parse("S-1-5-21-101-102-103").unwrap();
        let group = domain.group("S-1-5-21-101-102-103-512").unwrap();
        assert!(group.applies_to_account("S-1-5-21-101-102-103-1000"));
        assert!(!group.applies_to_account("S-1-5-21-999-102-103-1000"));
        assert!(!group.applies_to_account("S-1-5-21-101-102-103"));
        assert!(!group.applies_to_account("S-1-5-21-101-102-103-512"));
        for invalid in [
            "S-1-5-32-544",
            "S-1-5-21-101-102-104-512",
            "S-1-5-21-101-102-103-0512",
            "S-1-5-21-101-102-103-0",
            "S-1-5-21-101-102-103-4294967296",
            "S-1-5-21-101-102-103-512-1",
            "Domain Users",
        ] {
            assert_eq!(domain.group(invalid), None);
        }
        assert_eq!(ManagedDomain::parse("S-1-5-21-101-102-103-512"), None);
    }

    #[test]
    fn managed_group_resolution_is_exact_and_separate_from_management() {
        use vault_core::policy::{Access, allows};

        let domain = ManagedDomain::parse("S-1-5-21-101-102-103").unwrap();
        let readers = domain.group("S-1-5-21-101-102-103-1101").unwrap();
        let editors = domain.group("S-1-5-21-101-102-103-1102").unwrap();
        let vault = VaultId([1; 16]);
        let file = ResourceId([2; 16]);
        let principal = PrincipalId([3; 16]);
        let account = "S-1-5-21-101-102-103-1103";
        for operation in [
            Operation::ManagePolicy,
            Operation::ManageSharing,
            Operation::Restore,
        ] {
            assert!(ManagedDocumentGrant::new(readers, vault, file, operation).is_none());
        }
        let policy = [
            ManagedDocumentGrant::new(readers, vault, file, Operation::View).unwrap(),
            ManagedDocumentGrant::new(editors, vault, file, Operation::Edit).unwrap(),
        ];
        let grants = document_grants(&policy, principal, account, |group| {
            Ok::<_, ()>(group == readers)
        })
        .unwrap();
        let request = Access {
            principal,
            vault,
            resource: file,
            operation: Operation::View,
        };
        assert!(allows(&grants, request));
        assert!(!allows(
            &grants,
            Access {
                operation: Operation::Edit,
                ..request
            }
        ));
        assert!(!allows(
            &grants,
            Access {
                resource: ResourceId([4; 16]),
                ..request
            }
        ));
        assert!(
            document_grants(
                &policy,
                principal,
                "S-1-5-21-201-102-103-1103",
                |_| -> Result<bool, ()> {
                    panic!("foreign domain must not request membership");
                }
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            document_grants(&policy, principal, account, |group| {
                if group == readers { Ok(true) } else { Err(()) }
            })
            .is_err()
        );
    }
}
