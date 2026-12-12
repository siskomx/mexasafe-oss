use vault_protocol::{Operation, ResourceId, VaultId};

/// Opaque service identity; never constructed from a client-supplied display name.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PrincipalId(pub [u8; 16]);

#[derive(Clone, Debug)]
pub struct Grant {
    pub principal: PrincipalId,
    pub vault: VaultId,
    pub resources: Vec<ResourceId>,
    pub operations: Vec<Operation>,
}

#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub principal: PrincipalId,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub operation: Operation,
}

/// Explicit grants only. Edit does not imply export, delete, or database access.
/// Resolve group membership and deny/allow policy into current grants in the service.
pub fn allows(grants: &[Grant], access: Access) -> bool {
    scope_grants(grants, access.principal, access.vault, access.operation)
        .any(|grant| grant.resources.contains(&access.resource))
}

pub fn scope_grants(
    grants: &[Grant],
    principal: PrincipalId,
    vault: VaultId,
    operation: Operation,
) -> impl Iterator<Item = &Grant> {
    grants.iter().filter(move |grant| {
        grant.principal == principal
            && grant.vault == vault
            && grant.operations.contains(&operation)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_is_the_intersection_of_all_grant_dimensions() {
        let request = Access {
            principal: PrincipalId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            operation: Operation::Edit,
        };
        let grants = [Grant {
            principal: request.principal,
            vault: request.vault,
            resources: vec![request.resource],
            operations: vec![Operation::Edit],
        }];
        assert!(!allows(&[], request));
        assert!(allows(&grants, request));
        assert!(!allows(
            &grants,
            Access {
                principal: PrincipalId([9; 16]),
                ..request
            }
        ));
        assert!(!allows(
            &grants,
            Access {
                vault: VaultId([9; 16]),
                ..request
            }
        ));
        assert!(!allows(
            &grants,
            Access {
                resource: ResourceId([9; 16]),
                ..request
            }
        ));
        for operation in [
            Operation::Export,
            Operation::Delete,
            Operation::DatabaseRead,
            Operation::ManagePolicy,
        ] {
            assert!(!allows(
                &grants,
                Access {
                    operation,
                    ..request
                }
            ));
        }
    }
}
