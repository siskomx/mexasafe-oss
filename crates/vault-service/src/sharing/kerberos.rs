//! Kerberos account verification within an established TLS session.

use std::{
    io::{self, Read, Write},
    mem::{offset_of, size_of},
    os::windows::io::{AsHandle, OwnedHandle},
    ptr::{null, null_mut},
    time::Instant,
};

use vault_protocol::{VaultId, sharing::account};
use windows_sys::{
    Win32::{
        Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED},
        Security::{
            Authentication::Identity::{
                ASC_REQ_IDENTIFY, ASC_REQ_MUTUAL_AUTH, ASC_REQ_REPLAY_DETECT, ASC_RET_DELEGATE,
                ASC_RET_IDENTIFY, ASC_RET_MUTUAL_AUTH, ASC_RET_NULL_SESSION, ASC_RET_REPLAY_DETECT,
                AcceptSecurityContext, AcquireCredentialsHandleW, DeleteSecurityContext,
                FreeCredentialsHandle, ISC_REQ_IDENTIFY, ISC_REQ_MUTUAL_AUTH,
                ISC_REQ_REPLAY_DETECT, ISC_RET_MUTUAL_AUTH, ISC_RET_REPLAY_DETECT,
                InitializeSecurityContextW, QuerySecurityContextToken, SEC_CHANNEL_BINDINGS,
                SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_CRED,
                SECPKG_CRED_INBOUND, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer,
                SecBufferDesc,
            },
            Credentials::SecHandle,
        },
    },
    core::w,
};
use zeroize::Zeroizing;

use super::recipient_directory::KerberosAccount;
use super::{
    BoundRecipientConnection, Connection, ExchangeError, IO_TIMEOUT, SharedRecipientDirectory,
};
use crate::ipc::windows::{self, LaunchIdentity, own_token, token_user_sid};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Native(i32),
    InvalidContext,
    UnexpectedContextAttributes(u32),
    MissingBinding,
    InvalidServiceName,
    InvalidFrame,
    Identity(windows::Error),
    Recipient(ExchangeError),
}

impl Error {
    pub(crate) fn audit_reason(&self) -> String {
        let reason = match self {
            Self::Native(status) => return format!("0x{:08X}", *status as u32),
            Self::Io(error) => return format!("io-{:?}", error.kind()),
            Self::UnexpectedContextAttributes(flags) => return format!("attributes-0x{flags:08X}"),
            Self::InvalidContext => "invalid-context",
            Self::MissingBinding => "missing-binding",
            Self::InvalidServiceName => "invalid-service-name",
            Self::InvalidFrame => "invalid-frame",
            Self::Identity(_) => "identity",
            Self::Recipient(_) => "recipient",
        };
        reason.into()
    }
}

/// Use the dedicated service account's Kerberos credentials.
pub struct KerberosHost(Credentials);

impl KerberosHost {
    pub fn new() -> Result<Self, Error> {
        Credentials::acquire(SECPKG_CRED_INBOUND).map(Self)
    }

    pub fn authenticate_recipient(
        &self,
        mut connection: Connection,
        directory: &SharedRecipientDirectory,
        vault: VaultId,
    ) -> Result<BoundRecipientConnection, Error> {
        let mut binding = ChannelBinding::for_connection(&connection)?;
        connection.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        let mut token = read_token(&mut connection, account::Message::Initiate)?;
        let (native_token, reply) = self.accept(&mut token, &mut binding)?;
        let sid = token_user_sid(native_token.as_handle()).map_err(Error::Identity)?;
        let mut bound = connection
            .bind_recipient(directory, &sid, vault)
            .map_err(Error::Recipient)?;
        bound.kerberos_account = Some(KerberosAccount { sid, native_token });
        write_token(&mut bound.connection, account::Message::Response, &reply)?;
        bound
            .connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(Error::Io)?;
        Ok(bound)
    }

    /// Verify the recipient account and select only its enrollment for the
    /// vault requested on this connection.
    pub fn authenticate_selected_vault(
        &self,
        connection: Connection,
        directory: &SharedRecipientDirectory,
    ) -> Result<BoundRecipientConnection, Error> {
        let request = connection
            .receive_shared_vault()
            .map_err(Error::Recipient)?;
        self.authenticate_recipient(request.connection, directory, request.vault)
    }

    pub(crate) fn authenticate_vault_request(
        &self,
        connection: Connection,
        directory: &SharedRecipientDirectory,
        on_initial_failure: impl FnOnce(VaultId, &Error),
    ) -> Result<(BoundRecipientConnection, account::VaultPurpose), Error> {
        let request = connection
            .receive_vault_request()
            .map_err(Error::Recipient)?;
        let recipient = self
            .authenticate_recipient(request.connection, directory, request.vault)
            .inspect_err(|error| {
                if request.purpose == account::VaultPurpose::InitialEnrollment {
                    on_initial_failure(request.vault, error);
                }
            })?;
        Ok((recipient, request.purpose))
    }

    fn accept(
        &self,
        token: &mut [u8],
        binding: &mut ChannelBinding,
    ) -> Result<(OwnedHandle, Zeroizing<Vec<u8>>), Error> {
        let mut inputs = [
            buffer(SECBUFFER_TOKEN, token.as_mut_ptr().cast(), token.len()),
            buffer(
                SECBUFFER_CHANNEL_BINDINGS,
                binding.words.as_mut_ptr().cast(),
                binding.len,
            ),
        ];
        let inputs = buffers(&mut inputs);
        let mut output = Zeroizing::new(vec![0; account::MAX_TOKEN_BYTES]);
        let output_ptr = output.as_mut_ptr().cast();
        let mut outputs = [buffer(SECBUFFER_TOKEN, output_ptr, output.len())];
        let mut output_desc = buffers(&mut outputs);
        let mut context = SecurityContext(invalid_handle());
        let mut attributes = 0;
        let mut expiry = 0;
        // SAFETY: the credential is valid and owned by the host. The input
        // descriptors reference bounded mutable buffers and every output is
        // writable. No SSPI-allocated output token is requested.
        let status = unsafe {
            AcceptSecurityContext(
                &self.0.0,
                null(),
                &inputs,
                ASC_REQ_IDENTIFY | ASC_REQ_MUTUAL_AUTH | ASC_REQ_REPLAY_DETECT,
                SECURITY_NATIVE_DREP,
                &mut context.0,
                &mut output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        require_success(status)?;
        require_host_attributes(attributes)?;
        if !valid_handle(&context.0)
            || outputs[0].pvBuffer != output_ptr
            || outputs[0].BufferType != SECBUFFER_TOKEN
            || !(1..=output.len()).contains(&(outputs[0].cbBuffer as usize))
        {
            return Err(Error::InvalidContext);
        }
        output.truncate(outputs[0].cbBuffer as usize);
        let mut native_token = null_mut();
        // SAFETY: the completed context is owned and the output variable
        // receives the Windows handle for the authenticated account.
        let status = unsafe { QuerySecurityContextToken(&context.0, &mut native_token) };
        require_success(status)?;
        Ok((own_token(native_token).map_err(Error::Io)?, output))
    }
}

/// Use the recipient's current Windows credentials. The SPN must come from
/// independently verified deployment details for this host.
pub fn authenticate_client(
    connection: Connection,
    service_principal: &str,
) -> Result<Connection, Error> {
    authenticate_client_for(connection, service_principal, ClientAccount::Current)
}

/// Use the interactive token privately captured by the recipient broker.
/// Only local SSPI calls impersonate that user. TLS remains broker-owned.
pub fn authenticate_broker_client(
    connection: Connection,
    service_principal: &str,
    recipient: &LaunchIdentity,
) -> Result<Connection, Error> {
    authenticate_client_for(
        connection,
        service_principal,
        ClientAccount::Broker(recipient),
    )
}

pub fn authenticate_broker_vault(
    connection: Connection,
    vault: VaultId,
    service_principal: &str,
    recipient: &LaunchIdentity,
) -> Result<Connection, Error> {
    let connection = connection
        .request_shared_vault(vault)
        .map_err(Error::Recipient)?;
    authenticate_broker_client(connection, service_principal, recipient)
}

enum ClientAccount<'a> {
    Current,
    Broker(&'a LaunchIdentity),
}

impl ClientAccount<'_> {
    fn sspi<T>(&self, operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        match self {
            Self::Current => operation(),
            Self::Broker(recipient) => recipient
                .with_operator(operation)
                .map_err(Error::Identity)?,
        }
    }
}

fn authenticate_client_for(
    mut connection: Connection,
    service_principal: &str,
    account: ClientAccount<'_>,
) -> Result<Connection, Error> {
    if service_principal.is_empty()
        || service_principal.len() > 1024
        || service_principal.contains('\0')
    {
        return Err(Error::InvalidServiceName);
    }
    let target: Vec<_> = service_principal
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut binding = ChannelBinding::for_connection(&connection)?;
    connection.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
    let (credentials, mut context, token) = account.sspi(|| {
        let credentials = Credentials::acquire(SECPKG_CRED_OUTBOUND)?;
        let mut context = SecurityContext(invalid_handle());
        let token = initiate_client(&credentials, &mut context, &target, &mut binding, None)?;
        Ok((credentials, context, token))
    })?;
    write_token(&mut connection, account::Message::Initiate, &token)?;
    let mut response = read_token(&mut connection, account::Message::Response)?;
    account.sspi(|| {
        initiate_client(
            &credentials,
            &mut context,
            &target,
            &mut binding,
            Some(&mut response),
        )
    })?;
    connection
        .0
        .get_mut()
        .finish_handshake()
        .map_err(Error::Io)?;
    Ok(connection)
}

fn initiate_client(
    credentials: &Credentials,
    context: &mut SecurityContext,
    target: &[u16],
    binding: &mut ChannelBinding,
    token: Option<&mut [u8]>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let first = token.is_none();
    let mut inputs = vec![buffer(
        SECBUFFER_CHANNEL_BINDINGS,
        binding.words.as_mut_ptr().cast(),
        binding.len,
    )];
    if let Some(token) = token {
        inputs.push(buffer(
            SECBUFFER_TOKEN,
            token.as_mut_ptr().cast(),
            token.len(),
        ));
    }
    let inputs = buffers(&mut inputs);
    let mut output = Zeroizing::new(vec![0; account::MAX_TOKEN_BYTES]);
    let output_ptr = output.as_mut_ptr().cast();
    let mut outputs = [buffer(SECBUFFER_TOKEN, output_ptr, output.len())];
    let mut output_desc = buffers(&mut outputs);
    let mut attributes = 0;
    let mut expiry = 0;
    let next = &raw mut context.0;
    let previous = if first { null() } else { next.cast_const() };
    // SAFETY: the inputs and outputs are live for the call. On the last leg
    // SSPI permits the same context handle as input and output.
    let status = unsafe {
        InitializeSecurityContextW(
            &credentials.0,
            previous,
            target.as_ptr(),
            // Windows sends the identify-only flag from the initiator's request.
            ISC_REQ_IDENTIFY | ISC_REQ_MUTUAL_AUTH | ISC_REQ_REPLAY_DETECT,
            0,
            SECURITY_NATIVE_DREP,
            &inputs,
            0,
            next,
            &mut output_desc,
            &mut attributes,
            &mut expiry,
        )
    };
    let expected = if first {
        SEC_I_CONTINUE_NEEDED
    } else {
        SEC_E_OK
    };
    if status != expected {
        return Err(Error::Native(status));
    }
    if !valid_handle(&context.0) {
        return Err(Error::InvalidContext);
    }
    if first {
        if outputs[0].pvBuffer != output_ptr
            || outputs[0].BufferType != SECBUFFER_TOKEN
            || !(1..=output.len()).contains(&(outputs[0].cbBuffer as usize))
        {
            return Err(Error::InvalidContext);
        }
        output.truncate(outputs[0].cbBuffer as usize);
    } else {
        let required = ISC_RET_MUTUAL_AUTH | ISC_RET_REPLAY_DETECT;
        if attributes & required != required {
            return Err(Error::UnexpectedContextAttributes(attributes));
        }
        if outputs[0].cbBuffer != 0 {
            return Err(Error::InvalidContext);
        }
        output.clear();
    }
    Ok(output)
}

fn read_token(
    connection: &mut Connection,
    message: account::Message,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut header = [0; account::HEADER_BYTES];
    connection.read_exact(&mut header).map_err(Error::Io)?;
    let length = account::token_length(message, &header).map_err(|_| Error::InvalidFrame)?;
    let mut token = Zeroizing::new(vec![0; length]);
    connection.read_exact(&mut token).map_err(Error::Io)?;
    Ok(token)
}

fn write_token(
    connection: &mut Connection,
    message: account::Message,
    token: &[u8],
) -> Result<(), Error> {
    let frame = Zeroizing::new(account::encode(message, token).map_err(|_| Error::InvalidFrame)?);
    connection
        .write_all(&frame)
        .and_then(|()| connection.flush())
        .map_err(Error::Io)
}

const BINDING_PREFIX: &[u8] = b"tls-server-end-point:";
const BINDING_HEADER: usize = size_of::<SEC_CHANNEL_BINDINGS>();
const BINDING_WORDS: usize = (BINDING_HEADER + BINDING_PREFIX.len() + 64).div_ceil(4);

struct ChannelBinding {
    words: [u32; BINDING_WORDS],
    len: usize,
}

impl ChannelBinding {
    fn for_connection(connection: &Connection) -> Result<Self, Error> {
        let digest = connection
            .0
            .tls_server_end_point()
            .map_err(Error::Io)?
            .ok_or(Error::MissingBinding)?;
        Self::new(&digest)
    }

    fn new(digest: &[u8]) -> Result<Self, Error> {
        if !matches!(digest.len(), 32 | 48 | 64) {
            return Err(Error::MissingBinding);
        }
        let application_len = BINDING_PREFIX.len() + digest.len();
        let length = BINDING_HEADER + application_len;
        let mut bytes = [0; BINDING_WORDS * 4];
        let field_length = offset_of!(SEC_CHANNEL_BINDINGS, cbApplicationDataLength);
        let field_offset = offset_of!(SEC_CHANNEL_BINDINGS, dwApplicationDataOffset);
        bytes[field_length..field_length + 4]
            .copy_from_slice(&(application_len as u32).to_ne_bytes());
        bytes[field_offset..field_offset + 4]
            .copy_from_slice(&(BINDING_HEADER as u32).to_ne_bytes());
        bytes[BINDING_HEADER..BINDING_HEADER + BINDING_PREFIX.len()]
            .copy_from_slice(BINDING_PREFIX);
        bytes[BINDING_HEADER + BINDING_PREFIX.len()..length].copy_from_slice(digest);
        let mut words = [0; BINDING_WORDS];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        Ok(Self { words, len: length })
    }
}

fn buffer(kind: u32, data: *mut core::ffi::c_void, length: usize) -> SecBuffer {
    SecBuffer {
        cbBuffer: length as u32,
        BufferType: kind,
        pvBuffer: data,
    }
}

fn buffers(entries: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: entries.len() as u32,
        pBuffers: entries.as_mut_ptr(),
    }
}

fn require_host_attributes(attributes: u32) -> Result<(), Error> {
    let required = ASC_RET_IDENTIFY | ASC_RET_MUTUAL_AUTH | ASC_RET_REPLAY_DETECT;
    if attributes & required != required
        || attributes & (ASC_RET_DELEGATE | ASC_RET_NULL_SESSION) != 0
    {
        return Err(Error::UnexpectedContextAttributes(attributes));
    }
    Ok(())
}

fn require_success(status: i32) -> Result<(), Error> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(Error::Native(status))
    }
}

fn invalid_handle() -> SecHandle {
    SecHandle {
        dwLower: usize::MAX,
        dwUpper: usize::MAX,
    }
}

fn valid_handle(handle: &SecHandle) -> bool {
    handle.dwLower != usize::MAX && handle.dwUpper != usize::MAX
}

struct Credentials(SecHandle);

impl Credentials {
    fn acquire(direction: SECPKG_CRED) -> Result<Self, Error> {
        let mut credentials = Self(invalid_handle());
        let mut expiry = 0;
        // SAFETY: the package name is static and terminated. The output
        // pointers are writable. Windows selects the current account.
        let status = unsafe {
            AcquireCredentialsHandleW(
                null(),
                w!("Kerberos"),
                direction,
                null(),
                null(),
                None,
                null(),
                &mut credentials.0,
                &mut expiry,
            )
        };
        require_success(status)?;
        if !valid_handle(&credentials.0) {
            return Err(Error::InvalidContext);
        }
        Ok(credentials)
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        if valid_handle(&self.0) {
            // SAFETY: the guard owns the valid credential handle.
            unsafe { FreeCredentialsHandle(&self.0) };
        }
    }
}

struct SecurityContext(SecHandle);
impl Drop for SecurityContext {
    fn drop(&mut self) {
        if valid_handle(&self.0) {
            // SAFETY: the guard owns the valid security context.
            unsafe { DeleteSecurityContext(&self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_requires_identify_only_context() {
        let observed_without_identify = 0x0002_0806;
        assert!(matches!(
            require_host_attributes(observed_without_identify),
            Err(Error::UnexpectedContextAttributes(0x0002_0806))
        ));
        let identified = observed_without_identify | ASC_RET_IDENTIFY;
        assert!(require_host_attributes(identified).is_ok());
        for disallowed in [ASC_RET_DELEGATE, ASC_RET_NULL_SESSION] {
            assert!(require_host_attributes(identified | disallowed).is_err());
        }
    }

    #[test]
    fn kerberos_audit_reason_omits_transport_and_identity_details() {
        let sensitive = "unpublished machine name";
        let error = Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, sensitive));
        assert_eq!(error.audit_reason(), "io-UnexpectedEof");
        assert_eq!(
            Error::UnexpectedContextAttributes(ASC_RET_MUTUAL_AUTH).audit_reason(),
            "attributes-0x00000002"
        );
    }

    #[test]
    fn channel_binding_contains_exact_tls_server_endpoint_digest() {
        for length in [32, 48, 64] {
            let digest = vec![0x5a; length];
            let binding = ChannelBinding::new(&digest).unwrap();
            let bytes: Vec<_> = binding
                .words
                .into_iter()
                .flat_map(u32::to_ne_bytes)
                .collect();
            let mut application = BINDING_PREFIX.to_vec();
            application.extend_from_slice(&digest);
            assert_eq!(&bytes[BINDING_HEADER..binding.len], application);
            assert_eq!(binding.len, BINDING_HEADER + BINDING_PREFIX.len() + length);
            assert_eq!(binding.words[6] as usize, application.len());
            assert_eq!(binding.words[7] as usize, BINDING_HEADER);
        }
        assert!(matches!(
            ChannelBinding::new(&[0; 20]),
            Err(Error::MissingBinding)
        ));
    }
}
