//! Merge preprovisioned host sharing with authenticated local policy rows.

use std::collections::BTreeSet;

use vault_core::policy::PrincipalId;
use vault_protocol::{Operation, ProfileId, ResourceId, VaultId};

use super::{PROTECTED_SHARE_PROFILE, Policy, decode, id};

pub(crate) const MAX_BYTES: usize = 64 * 1024;
const HEADER: &str = "MexasafeProtectedSharing\t1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rejection {
    Record,
    Row,
    Scope,
    Conflict,
}

type Target = (VaultId, ResourceId);

pub(crate) fn merge(
    local_rows: &str,
    local: &Policy,
    bytes: &[u8],
    watch_limit: usize,
) -> Result<Policy, Rejection> {
    if bytes.len() > MAX_BYTES {
        return Err(Rejection::Record);
    }
    let mut lines = std::str::from_utf8(bytes)
        .map_err(|_| Rejection::Record)?
        .lines();
    if lines.next() != Some(HEADER) {
        return Err(Rejection::Record);
    }

    let mut sources = BTreeSet::new();
    let mut evidence = Vec::new();
    let mut pinned_vaults = BTreeSet::new();
    let mut grants = BTreeSet::new();
    let mut merged = String::from(local_rows.trim_end_matches(['\r', '\n']));
    for line in lines {
        let fields: Vec<_> = line.split('\t').take(8).collect();
        match fields.as_slice() {
            ["shared-protected-source", vault, resource, ..] if fields.len() == 7 => {
                if !sources.insert(target(vault, resource)?) {
                    return Err(Rejection::Conflict);
                }
            }
            [
                "shared-protected-resource-evidence",
                _,
                vault,
                resource,
                _,
                _,
            ] => {
                evidence.push(target(vault, resource)?);
            }
            ["shared-broker-pin", _, vault, _, _, profile, _]
                if id(profile).map(ProfileId) == Some(PROTECTED_SHARE_PROFILE) =>
            {
                pinned_vaults.insert(VaultId(id(vault).ok_or(Rejection::Row)?));
            }
            ["grant", principal, vault, resource, operation] => {
                let principal = PrincipalId(id(principal).ok_or(Rejection::Row)?);
                let operation = match *operation {
                    "view" => Operation::View,
                    "edit" => Operation::Edit,
                    "manage-sharing" => Operation::ManageSharing,
                    _ => return Err(Rejection::Row),
                };
                if !grants.insert((target(vault, resource)?, principal, operation as u8)) {
                    return Err(Rejection::Conflict);
                }
            }
            _ => return Err(Rejection::Row),
        }
        merged.push('\n');
        merged.push_str(line);
    }
    if sources.is_empty()
        || evidence.iter().any(|scope| !sources.contains(scope))
        || pinned_vaults
            .iter()
            .any(|&vault| !sources.iter().any(|&(id, _)| vault == id))
    {
        return Err(Rejection::Scope);
    }

    let policy = decode(merged.as_bytes(), watch_limit).ok_or(Rejection::Conflict)?;
    for &(vault, resource) in &sources {
        let scope = (vault, resource);
        let paths = local.vaults.get(&vault).ok_or(Rejection::Scope)?;
        let rule = policy
            .shared_protected_sources
            .get(&scope)
            .ok_or(Rejection::Scope)?;
        if local.shared_protected_sources.contains_key(&scope)
            || !local
                .protected_folder_mounts
                .contains_key(&(vault, rule.collection))
            || paths
                .first_imports
                .get(&rule.collection)
                .is_none_or(|folder| folder.operator != rule.owner)
            || paths.databases.contains_key(&resource)
            || paths.postgres.contains_key(&resource)
            || paths.sql_server.contains_key(&resource)
            || local
                .grants
                .iter()
                .any(|grant| grant.vault == vault && grant.resources.contains(&resource))
            || local.document_profiles.values().any(|profile| {
                (profile.allow_view || profile.allow_edit)
                    && (profile.resources.contains(&scope)
                        || profile
                            .collections
                            .iter()
                            .any(|collection| collection.vault == vault))
            })
        {
            return Err(Rejection::Scope);
        }
        let owner_grant =
            |operation: Operation| grants.contains(&(scope, rule.owner, operation as u8));
        if !owner_grant(Operation::View)
            || !owner_grant(Operation::ManageSharing)
            || owner_grant(Operation::Edit) != rule.edit
        {
            return Err(Rejection::Scope);
        }
    }
    if grants.iter().any(|&(scope, principal, _)| {
        !sources.contains(&scope) || policy.shared_protected_sources[&scope].owner != principal
    }) {
        return Err(Rejection::Scope);
    }
    Ok(policy)
}

fn target(vault: &str, resource: &str) -> Result<Target, Rejection> {
    Ok((
        VaultId(id(vault).ok_or(Rejection::Row)?),
        ResourceId(id(resource).ok_or(Rejection::Row)?),
    ))
}
