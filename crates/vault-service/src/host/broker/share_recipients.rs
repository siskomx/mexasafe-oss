//! Resolve enrolled share recipients off the broker intake thread.

use std::{
    collections::BTreeMap,
    ptr::{null, null_mut},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{
    broker::{
        Mode, Refusal,
        catalog::{Entry, PAGE_LIMIT, Page},
        share::Invitation,
        share_recipients::{Kind, Request},
    },
    prompt::validate_label,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertStringSidToSidW, EqualSid, LookupAccountNameW, LookupAccountSidW,
        PSID, SECURITY_MAX_SID_SIZE, SidTypeUser,
    },
};

use super::{
    Configuration, Coordinator, IntakeScope, InteractiveSession, LaunchIdentity, catalog::Catalog,
};
use crate::sessions::ExecutionIdentity;

const LOOKUP_LIMIT: Duration = Duration::from_secs(5);

struct Lookup {
    owner: ExecutionIdentity,
    catalog: Arc<Catalog>,
    request: Request,
    interactive: InteractiveSession,
    deadline: Instant,
    canceled: bool,
    worker: JoinHandle<Result<Page, Refusal>>,
}

#[derive(Default)]
pub(super) struct Discovery(Option<Lookup>);

impl Discovery {
    pub(super) fn page(
        &mut self,
        authority: &Coordinator,
        settings: &Configuration,
        launch: &LaunchIdentity,
        request: Request,
    ) -> Result<Page, Refusal> {
        let owner = launch.execution();
        let catalog = settings.catalog.as_ref().ok_or(Refusal::Denied)?;
        if !authority
            .permits_share_review(owner, request.vault, request.resource)
            .map_err(|_| Refusal::Unavailable)?
        {
            return Err(Refusal::Denied);
        }
        if let Some(lookup) = self.0.take() {
            if !lookup.worker.is_finished() {
                self.0 = Some(lookup);
                return Err(Refusal::Unavailable);
            }
            if lookup.owner.same_sign_in(owner)
                && lookup.request == request
                && Arc::ptr_eq(&lookup.catalog, catalog)
                && !lookup.canceled
            {
                if Instant::now() >= lookup.deadline
                    || lookup.interactive.require_current().is_err()
                {
                    return Err(Refusal::Unavailable);
                }
                return lookup.worker.join().map_err(|_| Refusal::Unavailable)?;
            }
        }

        let interactive = if request.kind == Kind::Hosted
            && catalog
                .protected_share_files
                .contains_key(&(request.vault, request.resource))
        {
            InteractiveSession::observe_operator(launch)
        } else {
            InteractiveSession::observe(owner.windows_session)
        }
        .map_err(|_| Refusal::Denied)?;
        let directory = Arc::clone(catalog);
        let accounts = settings.accounts.clone();
        let deadline = Instant::now() + LOOKUP_LIMIT;
        let worker = thread::Builder::new()
            .name("share-recipient-lookup".into())
            .spawn(move || discover(&directory, &accounts, owner.principal, request, deadline))
            .map_err(|_| Refusal::Unavailable)?;
        self.0 = Some(Lookup {
            owner,
            catalog: Arc::clone(catalog),
            request,
            interactive,
            deadline,
            canceled: false,
            worker,
        });
        Err(Refusal::Unavailable)
    }

    pub(super) fn cancel(&mut self, scope: IntakeScope) {
        if let Some(lookup) = &mut self.0
            && scope.matches_execution(lookup.owner)
        {
            lookup.canceled = true;
        }
    }
}

fn discover(
    catalog: &Catalog,
    accounts: &BTreeMap<String, PrincipalId>,
    owner: PrincipalId,
    request: Request,
    deadline: Instant,
) -> Result<Page, Refusal> {
    let paths = catalog.vaults.get(&request.vault).ok_or(Refusal::Denied)?;
    let mut candidates = BTreeMap::new();
    match request.kind {
        Kind::Local => {
            for (&(sender, recipient, file), binding) in &paths.local_shares {
                if sender == owner && file == request.resource {
                    candidates.insert(recipient.0, binding.mode);
                }
            }
        }
        Kind::Hosted => {
            let &(sender, _) = catalog
                .hosted_share_owners
                .get(&(request.vault, request.resource))
                .ok_or(Refusal::Denied)?;
            if sender != owner {
                return Err(Refusal::Denied);
            }
            for &(recipient, vault) in catalog.hosted_share_recipients.keys() {
                if vault == request.vault && recipient != owner {
                    candidates.insert(recipient.0, Mode::View);
                }
            }
        }
    }

    recipient_page(candidates, request.after, deadline, |id, mode| {
        let invitation = Invitation {
            vault: request.vault,
            resource: request.resource,
            recipient: id,
            mode,
        };
        let sources = match request.kind {
            Kind::Local => catalog.resolve_local_share(invitation, owner, false),
            Kind::Hosted
                if catalog
                    .protected_share_files
                    .contains_key(&(request.vault, request.resource)) =>
            {
                catalog.resolve_protected_share(invitation, owner)
            }
            Kind::Hosted => catalog.resolve_hosted_removal(invitation, owner),
        }
        .ok()?;
        if sources.scope.recipient.principal.0 != id {
            return None;
        }
        let mut matching = accounts
            .iter()
            .filter_map(|(sid, principal)| (principal.0 == id).then_some(sid));
        let sid = matching.next()?;
        (matching.next().is_none()).then_some(())?;
        account_name(sid)
    })
}

fn recipient_page(
    candidates: BTreeMap<[u8; 16], Mode>,
    after: Option<[u8; 16]>,
    deadline: Instant,
    mut resolve: impl FnMut([u8; 16], Mode) -> Option<String>,
) -> Result<Page, Refusal> {
    let mut entries = Vec::with_capacity(PAGE_LIMIT);
    for (id, mode) in candidates {
        if after.is_some_and(|after| id <= after) {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(Refusal::Unavailable);
        }
        if let Some(label) = resolve(id, mode).filter(|name| validate_label(name).is_ok()) {
            if entries.len() == PAGE_LIMIT {
                return Ok(Page {
                    entries,
                    more: true,
                });
            }
            entries.push(Entry { id, label });
        }
    }
    Ok(Page {
        entries,
        more: false,
    })
}

struct AccountSid(PSID);

impl Drop for AccountSid {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSidToSidW returned this LocalAlloc allocation.
        unsafe { LocalFree(self.0) };
    }
}

fn account_name(sid: &str) -> Option<String> {
    let text: Vec<u16> = sid.encode_utf16().chain([0]).collect();
    let mut raw_sid = null_mut();
    // SAFETY: the input is NUL-terminated and raw_sid is writable.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw_sid) } == 0 {
        return None;
    }
    let sid = AccountSid(raw_sid);
    let mut name = [0; 256];
    let mut domain = [0; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut account_type = 0;
    // SAFETY: sid is live and both buffers have their declared capacities.
    let found = unsafe {
        LookupAccountSidW(
            null(),
            sid.0,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut account_type,
        )
    };
    if found == 0 || account_type != SidTypeUser {
        return None;
    }
    let name = String::from_utf16(&name[..name.iter().position(|&c| c == 0)?]).ok()?;
    let domain = String::from_utf16(&domain[..domain.iter().position(|&c| c == 0)?]).ok()?;
    if name.is_empty() || domain.is_empty() {
        return None;
    }
    let label = format!("{domain}\\{name}");
    let wide: Vec<u16> = label.encode_utf16().chain([0]).collect();
    let mut round_trip = [0u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];
    let mut bytes = size_of_val(&round_trip) as u32;
    let mut resolved_domain = [0; 256];
    domain_len = resolved_domain.len() as u32;
    // SAFETY: wide is NUL-terminated and both output buffers have the declared capacities.
    let found = unsafe {
        LookupAccountNameW(
            null(),
            wide.as_ptr(),
            round_trip.as_mut_ptr().cast(),
            &mut bytes,
            resolved_domain.as_mut_ptr(),
            &mut domain_len,
            &mut account_type,
        )
    };
    if found == 0 || account_type != SidTypeUser {
        return None;
    }
    // SAFETY: both pointers are to SIDs returned by successful Windows APIs.
    (unsafe { EqualSid(sid.0, round_trip.as_mut_ptr().cast()) } != 0).then_some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_omits_unresolved_names_and_honors_the_cursor() {
        let candidates = (1..=10).map(|n| ([n; 16], Mode::View)).collect();
        let page = recipient_page(
            candidates,
            Some([1; 16]),
            Instant::now() + LOOKUP_LIMIT,
            |id, _| match id[0] {
                2 => None,
                3 => Some("Invalid\nname".into()),
                _ => Some("LAB\\Recipient".into()),
            },
        )
        .unwrap();
        assert_eq!(page.entries.len(), PAGE_LIMIT);
        assert_eq!(page.entries.first().unwrap().id, [4; 16]);
        assert_eq!(page.entries.last().unwrap().id, [9; 16]);
        assert!(page.more);
    }

    #[test]
    fn expired_lookup_never_publishes_names() {
        let candidates = BTreeMap::from([([1; 16], Mode::View)]);
        assert_eq!(
            recipient_page(candidates, None, Instant::now(), |_, _| unreachable!()),
            Err(Refusal::Unavailable),
        );
    }
}
