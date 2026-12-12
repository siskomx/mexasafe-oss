//! Select the remote endpoint from protected recipient policy.

use std::net::SocketAddr;

use vault_protocol::VaultId;

use super::{ConnectError, Connection, HostTrust};

/// A protected route for one vault. The broker obtains it independently
/// of the selected resource or the request's other untrusted inputs.
pub struct SharedHostRoute {
    vault: VaultId,
    locator: SocketAddr,
    trust: HostTrust,
    service_principal: String,
}

impl SharedHostRoute {
    #[cfg(windows)]
    pub(crate) fn display_host(&self) -> &str {
        self.trust.tls_name()
    }

    pub fn new(
        vault: VaultId,
        locator: SocketAddr,
        tls_name: String,
        service_principal: String,
        leaf_sha256: [u8; 32],
        trusted_ca_der: &[u8],
    ) -> Result<Self, ConnectError> {
        if vault.0 == [0; 16]
            || locator.port() == 0
            || locator.ip().is_unspecified()
            || locator.ip().is_multicast()
            || !valid_tls_name(&tls_name)
            || service_principal.is_empty()
            || service_principal.len() > 1024
            || service_principal.chars().any(char::is_control)
        {
            return Err(ConnectError::InvalidTrust);
        }
        let trust = HostTrust::new(tls_name, trusted_ca_der, leaf_sha256)?;
        Ok(Self {
            vault,
            locator,
            trust,
            service_principal,
        })
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn service_principal(&self) -> &str {
        &self.service_principal
    }

    pub fn connect(&self) -> Result<Connection, ConnectError> {
        self.trust.connect(self.locator)
    }
}

pub(crate) fn valid_tls_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(windows)]
#[derive(Debug)]
pub enum SharedHostOpenError {
    WrongEnrollment,
    Host(ConnectError),
    Account(super::kerberos::Error),
    Credential(super::ExchangeError),
    Enrollment(super::SharedEnrollmentExchangeError),
}

#[cfg(windows)]
impl SharedHostRoute {
    pub(crate) fn enrollment_binding(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut digest = Sha256::new();
        digest.update(b"Mexasafe pending shared enrollment host v1");
        digest.update(self.vault.0);
        digest.update(self.trust.leaf_sha256);
        digest.update((self.trust.tls_name().len() as u16).to_le_bytes());
        digest.update(self.trust.tls_name().as_bytes());
        digest.update(self.service_principal.as_bytes());
        digest.finalize().into()
    }

    pub(crate) fn check_enrollment_status(
        &self,
        login: &crate::ipc::windows::LaunchIdentity,
        expected: vault_core::storage::envelope::RecipientIdentity,
        fingerprint: [u8; 32],
        deadline: std::time::Instant,
    ) -> Result<super::SharedEnrollmentStatus, SharedHostOpenError> {
        let connection = self.connect_enrollment(
            login,
            expected,
            vault_protocol::sharing::account::VaultPurpose::EnrollmentStatus,
        )?;
        super::SharedEnrollmentStatus::verify(
            connection,
            expected,
            self.enrollment_binding(),
            fingerprint,
            deadline,
        )
        .map_err(SharedHostOpenError::Enrollment)
    }

    pub fn begin_initial_enrollment(
        &self,
        login: &crate::ipc::windows::LaunchIdentity,
        expected: vault_core::storage::envelope::RecipientIdentity,
        expected_rp: &str,
        deadline: std::time::Instant,
    ) -> Result<super::SharedEnrollmentClient, SharedHostOpenError> {
        let connection = self.connect_enrollment(
            login,
            expected,
            vault_protocol::sharing::account::VaultPurpose::InitialEnrollment,
        )?;
        super::SharedEnrollmentClient::begin(connection, expected, expected_rp, deadline)
            .map_err(SharedHostOpenError::Enrollment)
    }

    fn connect_enrollment(
        &self,
        login: &crate::ipc::windows::LaunchIdentity,
        expected: vault_core::storage::envelope::RecipientIdentity,
        purpose: vault_protocol::sharing::account::VaultPurpose,
    ) -> Result<Connection, SharedHostOpenError> {
        use vault_core::storage::envelope::RecipientKind;

        if expected.vault != self.vault
            || expected.principal != login.execution().principal
            || expected.kind != RecipientKind::Credential
        {
            return Err(SharedHostOpenError::WrongEnrollment);
        }
        let connection = self.connect().map_err(SharedHostOpenError::Host)?;
        let connection = connection
            .request_vault_for(self.vault, purpose)
            .map_err(SharedHostOpenError::Credential)?;
        super::kerberos::authenticate_broker_client(connection, self.service_principal(), login)
            .map_err(SharedHostOpenError::Account)
    }

    /// Verify the configured TLS host, authenticate the captured Windows
    /// account, and accept only the recipient's configured key challenge.
    pub fn begin_broker_recipient(
        &self,
        login: &crate::ipc::windows::LaunchIdentity,
        enrollment: &crate::auth::ledger::CurrentEnrollment,
    ) -> Result<super::RecipientChallenge, SharedHostOpenError> {
        use vault_core::storage::envelope::RecipientKind;

        let recipient = enrollment.credential.recipient();
        if recipient.vault != self.vault
            || recipient.principal != login.execution().principal
            || recipient.kind != RecipientKind::Credential
        {
            return Err(SharedHostOpenError::WrongEnrollment);
        }
        let connection = self.connect().map_err(SharedHostOpenError::Host)?;
        let connection = super::kerberos::authenticate_broker_vault(
            connection,
            self.vault,
            self.service_principal(),
            login,
        )
        .map_err(SharedHostOpenError::Account)?;
        let (rp, credential) = enrollment.credential.challenge_scope();
        connection
            .receive_recipient_challenge(rp, credential)
            .map_err(SharedHostOpenError::Credential)
    }
}
