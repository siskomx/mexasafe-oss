//! Account and enrollment verification for the installed shared host.

use std::{
    io,
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use vault_protocol::sharing::account::VaultPurpose;

use crate::{
    auth::ledger::{ProtectedShareAcceptance, windows_key},
    coordinator::{Coordinator, SharedDocumentApproval},
    domain::ManagedDocumentGrant,
    installed_policy::SharedHostCertificate,
    sharing::{
        Connection, HostEndpoint, HostListener, SharedRecipientDirectory, kerberos::KerberosHost,
    },
    windows_security::pin_service_directory,
};

use super::{
    SESSION_CAPACITY,
    broker::{APPROVAL_MS, catalog::Catalog},
    shared_source::Sources,
};

pub(super) struct Configuration {
    pub address: SocketAddr,
    pub certificate: SharedHostCertificate,
    pub recipients: SharedRecipientDirectory,
    pub managed_grants: Vec<ManagedDocumentGrant>,
    pub catalog: Arc<Catalog>,
    pub workspace: std::path::PathBuf,
}

impl Configuration {
    pub(super) fn start(
        self,
        authority: Arc<Coordinator>,
        sources: Arc<Sources>,
    ) -> io::Result<HostListener> {
        let endpoint = HostEndpoint::from_service_certificate(
            &self.certificate.owner,
            self.certificate.leaf_sha256,
        )?;
        let kerberos = KerberosHost::new()
            .map_err(|_| io::Error::other("shared host Kerberos credentials unavailable"))?;
        let socket = TcpListener::bind(self.address)?;
        HostListener::start_controlled(
            socket,
            endpoint,
            SESSION_CAPACITY,
            move |connection, canceled| {
                let _ = self.serve(&kerberos, &authority, &sources, connection, canceled);
            },
        )
    }

    fn serve(
        &self,
        kerberos: &KerberosHost,
        authority: &Coordinator,
        sources: &Sources,
        connection: Connection,
        canceled: &AtomicBool,
    ) -> Option<()> {
        let (account, purpose) = kerberos
            .authenticate_vault_request(connection, &self.recipients, |_vault, _error| {
                #[cfg(test)]
                if super::installed::milestone_3_authenticator().is_some() {
                    super::audit_events::record_office_fixture_stage(
                        _vault.0,
                        &format!("shared-enrollment-host-kerberos-{}", _error.audit_reason()),
                    );
                }
            })
            .ok()?;
        let vault = account.vault();
        let paths = self.catalog.vaults.get(&vault)?;
        let directory = &paths.ledger_directory;
        let _pin = pin_service_directory(directory, &self.certificate.owner).ok()?;
        let mut ledger = windows_key::open(directory, vault).ok()?;
        let deadline = Instant::now() + Duration::from_millis(APPROVAL_MS);
        if purpose == VaultPurpose::InitialEnrollment {
            let label = self.catalog.users.get(&account.principal())?;
            return account
                .serve_initial_enrollment(
                    &mut ledger,
                    paths.registration.as_ref()?,
                    label,
                    deadline,
                    || !canceled.load(Ordering::Acquire),
                )
                .ok();
        }
        if purpose == VaultPurpose::EnrollmentStatus {
            return account
                .serve_enrollment_status(&mut ledger, deadline, || {
                    !canceled.load(Ordering::Acquire)
                })
                .ok();
        }
        let recipient = account
            .prepare_challenge(&ledger, deadline)
            .ok()?
            .receive_assertion()
            .ok()?
            .verify(&mut ledger)
            .ok()?
            .acknowledge()
            .ok()?;
        let identity = recipient.identity();
        let principal = identity.principal;
        let editable = sources.editable_resources(authority, vault);
        let selected = recipient
            .receive_hosted_document_selection(
                authority,
                &ledger,
                &self.managed_grants,
                |deadline| {
                    sources.protected_discovery_grants(authority, &ledger, identity, deadline)
                },
                (
                    |resource| {
                        sources
                            .protected_offer(
                                authority,
                                &ledger,
                                identity,
                                resource,
                                vault_protocol::broker::Mode::View,
                            )
                            .map_or_else(
                                || {
                                    sources.includes(authority, vault, resource)
                                        && ledger
                                            .hosted_view_allowed(principal, resource)
                                            .unwrap_or(false)
                                },
                                |view| {
                                    view || sources.protected_offer(
                                        authority,
                                        &ledger,
                                        identity,
                                        resource,
                                        vault_protocol::broker::Mode::Edit,
                                    ) == Some(true)
                                },
                            )
                    },
                    |resource| {
                        editable.contains(&resource)
                            && sources
                                .protected_offer(
                                    authority,
                                    &ledger,
                                    identity,
                                    resource,
                                    vault_protocol::broker::Mode::Edit,
                                )
                                .unwrap_or(true)
                    },
                ),
            )
            .ok()?;
        let verified = selected
            .verify_configured_recipient_broker(&self.recipients)
            .ok()?;
        let reader = verified.verify_configured_endpoint(&self.recipients).ok()?;
        let (scope, recipient) = reader.scope();
        let source = sources.get(authority, scope.vault, scope.resource, scope.mode)?;
        let current = || {
            if canceled.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            source.require_current(authority)
        };
        current().ok()?;
        let owner_source = source.document();
        if let Some(mount) = owner_source.mount
            && ledger
                .accept_protected_hosted_grant(
                    recipient,
                    scope.resource,
                    owner_source.caller.principal,
                    mount.grant_binding,
                    scope.mode,
                )
                .ok()?
                == ProtectedShareAcceptance::Revoked
        {
            return reader.reply_protected_share_revoked().ok();
        }
        let approval = SharedDocumentApproval {
            recipient,
            resource: scope.resource,
            profile: scope.profile,
            mode: scope.mode,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        let managed = (owner_source.mount.is_none()
            && !authority.has_direct_shared_grant(approval).ok()?)
        .then_some(self.managed_grants.as_slice());
        let mut document = reader
            .activate_hosted_document(authority, &ledger, approval, owner_source, managed)
            .ok()?;
        use vault_protocol::sharing::lease::Status;
        if document.serve_status_checked(current).ok()? != Status::Active {
            return None;
        }
        document
            .serve_source_snapshot(
                &ledger,
                |deadline, limit, still_receiving| {
                    #[cfg(test)]
                    if owner_source.mount.is_some()
                        && let Some(marker) =
                            super::installed::milestone_3_capture_hold(scope.resource)
                    {
                        super::audit_events::record_office_fixture_stage(
                            scope.resource.0,
                            "protected-share-initial-capture-held",
                        );
                        let hold_until = deadline.min(Instant::now() + Duration::from_secs(40));
                        while Instant::now() < hold_until && marker.is_file() {
                            still_receiving(true)?;
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                    source.capture(authority, &ledger, deadline, limit, still_receiving)
                },
                current,
            )
            .ok()?;
        while document
            .serve_hosted_messages(
                &ledger,
                current,
                &self.workspace,
                &mut |commit, still_waiting| {
                    source.commit(authority, &ledger, commit, still_waiting)
                },
            )
            .ok()?
            == Status::Active
        {}
        Some(())
    }
}
