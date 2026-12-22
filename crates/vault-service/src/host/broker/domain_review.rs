use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use vault_core::policy::PrincipalId;
use vault_protocol::{
    Operation, ResourceId, VaultId,
    broker::{
        Refusal,
        domain_review::{BROWSE, EDIT, Entry, Kind, PAGE_LIMIT, Page, Request, Revision, VIEW},
    },
};

use crate::{coordinator::DomainRoleReview, domain::DirectoryReview};

use super::{Configuration, Coordinator, InteractiveSession, LaunchIdentity, ManagedDocumentGrant};

pub(super) fn require_review(
    authority: &Coordinator,
    caller: &LaunchIdentity,
    vault: VaultId,
) -> Result<InteractiveSession, Refusal> {
    if !authority
        .permits_managed_policy_review(caller.execution().principal, vault)
        .map_err(|_| Refusal::Unavailable)?
    {
        return Err(Refusal::Denied);
    }
    let session = InteractiveSession::observe_operator(caller).map_err(|_| Refusal::Denied)?;
    session.require_current().map_err(|_| Refusal::Denied)?;
    Ok(session)
}

pub(super) fn page(
    authority: &Coordinator,
    settings: &Configuration,
    request: Request,
) -> Result<Page, Refusal> {
    let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
    if !catalog.vaults.contains_key(&request.vault) {
        return Err(Refusal::Denied);
    }
    let entries = match request.kind {
        Kind::Roles => authority
            .domain_role_assignments(request.vault)
            .map_err(|_| Refusal::Unavailable)?
            .into_iter()
            .skip(usize::from(request.offset))
            .take(PAGE_LIMIT + 1)
            .map(|(principal, permissions)| Entry {
                subject: principal.0,
                label: role_label(&catalog.users, principal),
                permissions,
            })
            .collect(),
        Kind::GroupGrants => group_grants(&settings.managed_document_grants, request.vault)
            .into_iter()
            .skip(usize::from(request.offset))
            .take(PAGE_LIMIT + 1)
            .map(|((label, resource), permissions)| Entry {
                subject: resource.0,
                label,
                permissions,
            })
            .collect(),
    };
    let mut entries: Vec<_> = entries;
    let more = entries.len() > PAGE_LIMIT;
    entries.truncate(PAGE_LIMIT);
    Ok(Page { entries, more })
}

pub(super) fn revision(
    authority: &Coordinator,
    settings: &Configuration,
    vault: VaultId,
) -> Result<Revision, Refusal> {
    let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
    if !catalog.vaults.contains_key(&vault) {
        return Err(Refusal::Denied);
    }
    let roles = authority
        .domain_role_review(vault)
        .map_err(|_| Refusal::Unavailable)?;
    let groups = group_grants(&settings.managed_document_grants, vault);
    let revision = review_revision(vault, &catalog.users, &roles.assignments, &groups)?;
    if let Some(directory) = settings.managed_directory_reviews.get(&vault) {
        return Ok(bind_managed_scope(
            revision,
            &roles,
            directory,
            settings.managed_audit_bindings.get(&vault).copied(),
        ));
    }
    Ok(revision)
}

fn bind_managed_scope(
    mut revision: Revision,
    roles: &DomainRoleReview,
    directory: &DirectoryReview,
    audit: Option<[u8; 32]>,
) -> Revision {
    let mut hash = Sha256::new();
    hash.update(b"Mexasafe managed access review v2\0");
    hash.update(revision.digest);
    hash.update((roles.management.len() as u64).to_le_bytes());
    for (principal, resource) in &roles.management {
        hash.update(principal.0);
        hash.update(resource.0);
    }
    hash.update((roles.recovery.len() as u64).to_le_bytes());
    for (principal, credential) in &roles.recovery {
        hash.update(principal.0);
        hash.update(credential);
    }
    hash.update(directory.domain.sid_bytes());
    hash.update(directory.host.as_bytes());
    hash.update([0]);
    if let Some(audit) = audit {
        hash.update(audit);
    }
    revision.digest = hash.finalize().into();
    revision
}

fn role_label(users: &BTreeMap<PrincipalId, String>, principal: PrincipalId) -> String {
    users
        .get(&principal)
        .cloned()
        .unwrap_or_else(|| format!("{:032x}", u128::from_be_bytes(principal.0)))
}

fn review_revision(
    vault: VaultId,
    users: &BTreeMap<PrincipalId, String>,
    roles: &BTreeMap<PrincipalId, u8>,
    groups: &BTreeMap<(String, ResourceId), u8>,
) -> Result<Revision, Refusal> {
    let principals = u32::try_from(roles.len()).map_err(|_| Refusal::Unavailable)?;
    let group_rules = u32::try_from(groups.len()).map_err(|_| Refusal::Unavailable)?;
    let mut hash = Sha256::new();
    hash.update(b"Mexasafe managed access review v1\0");
    hash.update(vault.0);
    hash.update(principals.to_le_bytes());
    hash.update(group_rules.to_le_bytes());
    for (&principal, permissions) in roles {
        let label = role_label(users, principal);
        hash.update(principal.0);
        hash.update([*permissions]);
        hash.update((label.len() as u64).to_le_bytes());
        hash.update(label.as_bytes());
    }
    for ((group, resource), permissions) in groups {
        hash.update(resource.0);
        hash.update([*permissions]);
        hash.update((group.len() as u64).to_le_bytes());
        hash.update(group.as_bytes());
    }
    Ok(Revision {
        digest: hash.finalize().into(),
        principals,
        group_rules,
    })
}

fn group_grants(
    rules: &[ManagedDocumentGrant],
    vault: VaultId,
) -> BTreeMap<(String, ResourceId), u8> {
    let mut grants = BTreeMap::new();
    for rule in rules {
        let (scope, resource) = rule.target();
        if scope != vault {
            continue;
        }
        let operation = match rule.operation() {
            Operation::BrowseMetadata => BROWSE,
            Operation::View => VIEW,
            Operation::Edit => EDIT,
            _ => continue,
        };
        *grants
            .entry((rule.group().to_sddl(), resource))
            .or_default() |= operation;
    }
    grants
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ManagedDomain;

    #[test]
    fn group_review_preserves_the_exact_group_resource_and_vault() {
        let group = ManagedDomain::parse("S-1-5-21-1-2-3")
            .unwrap()
            .group("S-1-5-21-1-2-3-101")
            .unwrap();
        let vault = VaultId([1; 16]);
        let resource = ResourceId([2; 16]);
        let rules = [
            ManagedDocumentGrant::new(group, vault, resource, Operation::View).unwrap(),
            ManagedDocumentGrant::new(group, vault, resource, Operation::Edit).unwrap(),
            ManagedDocumentGrant::new(group, VaultId([3; 16]), resource, Operation::BrowseMetadata)
                .unwrap(),
        ];
        assert_eq!(
            group_grants(&rules, vault),
            BTreeMap::from([((group.to_sddl(), resource), VIEW | EDIT)])
        );
    }

    #[test]
    fn managed_revision_tracks_the_exact_scopes_and_destinations() {
        let operator = PrincipalId([1; 16]);
        let mut roles = DomainRoleReview {
            management: [(operator, ResourceId([2; 16]))].into(),
            recovery: [(operator, [3; 16])].into(),
            ..Default::default()
        };
        let base = Revision {
            digest: [9; 32],
            principals: 1,
            group_rules: 1,
        };
        let directory = DirectoryReview::new("dc.example.invalid", "S-1-5-21-1-2-3").unwrap();
        let audit = Some([4; 32]);
        let first = bind_managed_scope(base, &roles, &directory, audit);
        assert_eq!(bind_managed_scope(base, &roles, &directory, audit), first);
        assert_ne!(bind_managed_scope(base, &roles, &directory, None), first);
        assert_ne!(
            bind_managed_scope(base, &roles, &directory, Some([5; 32])),
            first
        );
        for other in [
            DirectoryReview::new("other.example.invalid", "S-1-5-21-1-2-3").unwrap(),
            DirectoryReview::new("dc.example.invalid", "S-1-5-21-1-2-4").unwrap(),
        ] {
            assert_ne!(bind_managed_scope(base, &roles, &other, audit), first);
        }
        roles.management = [(operator, ResourceId([6; 16]))].into();
        assert_ne!(bind_managed_scope(base, &roles, &directory, audit), first);
        roles.management = [(operator, ResourceId([2; 16]))].into();
        roles.recovery = [(operator, [7; 16])].into();
        let reassigned = bind_managed_scope(base, &roles, &directory, audit);
        assert_ne!(reassigned.digest, first.digest);
        assert_eq!(reassigned.principals, first.principals);
    }

    #[test]
    fn policy_review_revision_tracks_only_the_reviewed_vault_and_rules() {
        let vault = VaultId([1; 16]);
        let principal = PrincipalId([2; 16]);
        let roles = BTreeMap::from([(
            principal,
            vault_protocol::broker::domain_review::MANAGE_POLICY,
        )]);
        let group = ("S-1-5-21-1-2-3-5".to_owned(), ResourceId([3; 16]));
        let mut groups = BTreeMap::from([(group.clone(), VIEW)]);
        let mut users = BTreeMap::from([(principal, "Vault Operations".to_owned())]);
        let first = review_revision(vault, &users, &roles, &groups).unwrap();
        assert_eq!((first.principals, first.group_rules), (1, 1));
        users.insert(PrincipalId([4; 16]), "Unrelated account".to_owned());
        assert_eq!(
            review_revision(vault, &users, &roles, &groups).unwrap(),
            first
        );
        let other = review_revision(VaultId([5; 16]), &users, &roles, &groups).unwrap();
        assert_ne!(other.digest, first.digest);
        groups.insert(group, VIEW | EDIT);
        assert_ne!(
            review_revision(vault, &users, &roles, &groups)
                .unwrap()
                .digest,
            first.digest
        );
    }
}
