//! Native WebAuthn assertion capture for one enrolled USB credential. The
//! service still needs to verify the signature and continued presence.

use std::{
    num::NonZeroUsize,
    ptr::{addr_of, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::RecvTimeoutError,
    },
    thread,
    time::Duration,
};

use vault_protocol::{
    prompt::{MAX_AUTH_DATA_BYTES, MAX_SIGNATURE_BYTES, MIN_AUTH_DATA_BYTES},
    sharing::recipient::Assertion as SharedAssertion,
    windows::MIN_SECURITY_KEY_API_VERSION,
};
use windows_sys::{
    Win32::{
        Foundation::HWND, Networking::WindowsWebServices::*,
        System::Threading::GetCurrentProcessId, UI::WindowsAndMessaging::GetWindowThreadProcessId,
    },
    core::GUID,
};
use zeroize::Zeroizing;

use super::{
    AssertionRequest, MAX_CREDENTIAL_BYTES, client_data, prompt_cancel::RemoteCancellation,
    verify::UnverifiedAssertion,
};
use crate::{
    coordinator::ApprovalCancellation,
    sharing::{Connection, ExchangeError, RecipientChallenge},
};

pub mod attestation;
mod registration;
pub use registration::{
    RegistrationCapture, request_relayed_usb_registration, request_usb_registration,
};

pub use vault_protocol::windows::security_key_api_version as api_version;
const CANCELLATION_POLL: Duration = Duration::from_millis(25);

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedApi(u32),
    InvalidPromptWindow,
    InvalidTimeout,
    ApprovalEnded,
    CancellationUnavailable,
    Native(i32),
    InvalidAssertion,
    InvalidRegistration,
    WrongCredential,
    WrongTransport,
    MissingPrf,
}

pub struct Cancellation(GUID);

impl Cancellation {
    /// Allocate a new operation identifier. Keep it for this operation only.
    pub fn new() -> Result<Self, Error> {
        let mut id = GUID::default();
        // SAFETY: Windows writes a GUID to the live output pointer.
        let result = unsafe { WebAuthNGetCancellationId(&mut id) };
        success(result)?;
        Ok(Self(id))
    }

    pub fn cancel(&self) -> Result<(), Error> {
        // SAFETY: the identifier is a live, WebAuthn-issued GUID value.
        success(unsafe { WebAuthNCancelCurrentOperation(&self.0) })
    }
}

/// Invoke only from the trusted interactive prompt process. The parent window
/// must belong to this process. The callback that initiated approval supplies
/// the request and the stable enrollment input rather than accepting IPC text.
pub fn request_usb_assertion(
    owner_window: NonZeroUsize,
    request: &AssertionRequest,
    timeout: Duration,
    cancellation: &Cancellation,
) -> Result<UnverifiedAssertion, Error> {
    let returned = capture_usb_assertion(
        owner_window,
        request.rp_id(),
        request.credential_id(),
        request.client_data(),
        Some(request.prf_input()),
        timeout,
        cancellation,
    )?;
    let signed = returned.copy_signed(request.credential_id())?;
    let prf_output = returned.copy_prf()?;
    Ok(UnverifiedAssertion {
        credential_id: signed.credential,
        authenticator_data: signed.authenticator_data,
        signature: signed.signature,
        prf_output,
    })
}

#[derive(Debug)]
pub enum SharedProofError {
    Capture(Error),
    Exchange(ExchangeError),
}

/// Capture and submit once from a trusted prompt with relay cancellation.
/// Capture failure consumes the challenge and closes its connection.
pub fn submit_relayed_shared_usb_assertion(
    owner_window: NonZeroUsize,
    challenge: RecipientChallenge,
    timeout: Duration,
    approval: &RemoteCancellation,
) -> Result<Connection, SharedProofError> {
    let signed = request_cancellable(
        |cancellation| {
            request_shared_usb_assertion(owner_window, &challenge, timeout, cancellation)
        },
        |wait| approval.approval_ended(wait),
    )
    .map_err(SharedProofError::Capture)?;
    let connection = challenge
        .submit(signed.shared_assertion())
        .and_then(|submitted| submitted.confirm())
        .map_err(SharedProofError::Exchange)?;
    if approval.approval_ended(Duration::ZERO) {
        return Err(SharedProofError::Capture(Error::ApprovalEnded));
    }
    Ok(connection)
}

/// Capture a signature for the selected shared enrollment. The caller owns
/// the trusted prompt window and its per-operation cancellation.
pub fn request_shared_usb_assertion(
    owner_window: NonZeroUsize,
    request: &RecipientChallenge,
    timeout: Duration,
    cancellation: &Cancellation,
) -> Result<SignedUsbAssertion, Error> {
    let challenge = request.challenge();
    let client = client_data("webauthn.get", challenge.rp_id, challenge.challenge)
        .map_err(|_| Error::InvalidAssertion)?;
    capture_usb_assertion(
        owner_window,
        challenge.rp_id,
        challenge.credential,
        client.as_bytes(),
        None,
        timeout,
        cancellation,
    )?
    .copy_signed(challenge.credential)
}

pub struct SignedUsbAssertion {
    credential: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

impl SignedUsbAssertion {
    pub fn shared_assertion(&self) -> SharedAssertion<'_> {
        SharedAssertion {
            credential: &self.credential,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}

fn capture_usb_assertion(
    owner_window: NonZeroUsize,
    rp_id: &str,
    credential_id: &[u8],
    client_data: &[u8],
    mut prf_input: Option<[u8; 32]>,
    timeout: Duration,
    cancellation: &Cancellation,
) -> Result<NativeAssertion, Error> {
    require_api(api_version())?;
    let (hwnd, milliseconds) = prompt_parameters(owner_window, timeout)?;

    let rp: Vec<u16> = rp_id.encode_utf16().chain(std::iter::once(0)).collect();
    let mut credential_bytes = credential_id.to_vec();
    let mut client_bytes = client_data.to_vec();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: client_bytes.len() as u32,
        pbClientDataJSON: client_bytes.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut allowed = WEBAUTHN_CREDENTIAL_EX {
        dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
        cbId: credential_bytes.len() as u32,
        pbId: credential_bytes.as_mut_ptr(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        dwTransports: WEBAUTHN_CTAP_TRANSPORT_USB,
    };
    let mut allowed_ptr = &mut allowed as *mut _;
    let mut allow_list = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: 1,
        ppCredentials: &mut allowed_ptr,
    };
    let mut salt = prf_input.as_mut().map(|input| WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: input.len() as u32,
        pbFirst: input.as_mut_ptr(),
        cbSecond: 0,
        pbSecond: null_mut(),
    });
    let mut prf = salt.as_mut().map(|salt| WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: salt,
        ..Default::default()
    });
    let mut cancellation_id = cancellation.0;
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: milliseconds,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        pCancellationId: &mut cancellation_id,
        pAllowCredentialList: &mut allow_list,
        // Leave the raw hmac-secret flag unset. Windows applies WebAuthn PRF
        // domain separation to the enrollment input.
        pHmacSecretSaltValues: prf.as_mut().map_or(null_mut(), |value| value),
        ..Default::default()
    };
    let mut raw = null_mut();
    // SAFETY: the input records and their referenced buffers stay live for
    // this synchronous call, and Windows owns the returned allocation.
    let result = unsafe {
        WebAuthNAuthenticatorGetAssertion(hwnd, rp.as_ptr(), &client, &options, &mut raw)
    };
    let returned = NativeAssertion(raw);
    success(result)?;
    Ok(returned)
}

/// Run the prompt in its trusted window process and route service approval
/// cancellation to the matching native operation. The service must still
/// recheck authority before accepting a captured assertion.
pub fn request_guarded_usb_assertion(
    owner_window: NonZeroUsize,
    request: &AssertionRequest,
    timeout: Duration,
    approval: ApprovalCancellation,
) -> Result<UnverifiedAssertion, Error> {
    request_cancellable(
        |cancellation| request_usb_assertion(owner_window, request, timeout, cancellation),
        move |wait| approval.wait_timeout(wait) != Err(RecvTimeoutError::Timeout),
    )
}

/// Capture with wait-only handles supplied by the authenticated prompt launch.
pub fn request_relayed_usb_assertion(
    owner_window: NonZeroUsize,
    request: &AssertionRequest,
    timeout: Duration,
    approval: &RemoteCancellation,
) -> Result<UnverifiedAssertion, Error> {
    request_cancellable(
        |cancellation| request_usb_assertion(owner_window, request, timeout, cancellation),
        |wait| approval.approval_ended(wait),
    )
}

fn request_cancellable<T>(
    capture: impl FnOnce(&Cancellation) -> Result<T, Error>,
    mut approval_ended: impl FnMut(Duration) -> bool + Send,
) -> Result<T, Error> {
    let cancellation = Cancellation::new()?;
    if approval_ended(Duration::ZERO) {
        return Err(Error::ApprovalEnded);
    }
    let finished = AtomicBool::new(false);
    thread::scope(|scope| {
        let native_cancel = &cancellation;
        let finished_flag = &finished;
        let watch = thread::Builder::new()
            .name("mexasafe-prompt-cancellation".into())
            .spawn_scoped(scope, move || {
                watch_prompt(approval_ended, native_cancel, finished_flag)
            })
            .map_err(|_| Error::CancellationUnavailable)?;
        let completion = PromptCompletion(&finished);
        let result = capture(&cancellation);
        drop(completion);
        match watch.join() {
            Ok(false) => result,
            Ok(true) => Err(Error::ApprovalEnded),
            Err(_) => Err(Error::CancellationUnavailable),
        }
    })
}

fn watch_prompt(
    mut approval_ended: impl FnMut(Duration) -> bool,
    cancellation: &Cancellation,
    finished: &AtomicBool,
) -> bool {
    loop {
        let complete = finished.load(Ordering::Acquire);
        let wait = if complete {
            Duration::ZERO
        } else {
            CANCELLATION_POLL
        };
        if approval_ended(wait) {
            break;
        }
        if complete {
            return false;
        }
    }
    while !finished.load(Ordering::Acquire) {
        // Keep trying if revocation arrived before WebAuthn registered the
        // operation. Any assertion from this prompt is discarded below.
        if cancellation.cancel().is_ok() {
            break;
        }
        thread::sleep(CANCELLATION_POLL);
    }
    true
}

struct PromptCompletion<'a>(&'a AtomicBool);

impl Drop for PromptCompletion<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn prompt_parameters(owner_window: NonZeroUsize, timeout: Duration) -> Result<(HWND, u32), Error> {
    let hwnd = owner_window.get() as HWND;
    let mut owner_pid = 0;
    // SAFETY: hwnd is an opaque Windows handle and owner_pid is writable.
    let thread = unsafe { GetWindowThreadProcessId(hwnd, &mut owner_pid) };
    // SAFETY: this Win32 call takes no arguments.
    if thread == 0 || owner_pid != unsafe { GetCurrentProcessId() } {
        return Err(Error::InvalidPromptWindow);
    }
    let milliseconds = u32::try_from(timeout.as_millis()).map_err(|_| Error::InvalidTimeout)?;
    if milliseconds == 0 {
        return Err(Error::InvalidTimeout);
    }
    Ok((hwnd, milliseconds))
}

fn require_api(version: u32) -> Result<(), Error> {
    if version < MIN_SECURITY_KEY_API_VERSION {
        Err(Error::UnsupportedApi(version))
    } else {
        Ok(())
    }
}

struct NativeAssertion(*mut WEBAUTHN_ASSERTION);

impl NativeAssertion {
    fn checked_ptr(&self) -> Result<*const WEBAUTHN_ASSERTION, Error> {
        let ptr = self.0;
        if ptr.is_null() {
            return Err(Error::InvalidAssertion);
        }
        // SAFETY: all response versions expose dwVersion as the first field.
        // Use raw field reads so an older allocation never becomes a reference
        // to the larger current Rust ABI struct.
        let version = unsafe { addr_of!((*ptr).dwVersion).read() };
        if version < WEBAUTHN_ASSERTION_VERSION_4 {
            return Err(Error::InvalidAssertion);
        }
        Ok(ptr)
    }

    fn copy_signed(&self, expected_credential: &[u8]) -> Result<SignedUsbAssertion, Error> {
        let ptr = self.checked_ptr()?;
        // SAFETY: version 4 supplies every field used below. The response and
        // its buffers remain owned by this guard until all copies complete.
        unsafe {
            if addr_of!((*ptr).dwUsedTransport).read() != WEBAUTHN_CTAP_TRANSPORT_USB {
                return Err(Error::WrongTransport);
            }
            let selected = addr_of!((*ptr).Credential).read();
            let credential = bounded(selected.pbId, selected.cbId, 1, MAX_CREDENTIAL_BYTES)?;
            if credential != expected_credential {
                return Err(Error::WrongCredential);
            }
            let authenticator_data = bounded(
                addr_of!((*ptr).pbAuthenticatorData).read(),
                addr_of!((*ptr).cbAuthenticatorData).read(),
                MIN_AUTH_DATA_BYTES,
                MAX_AUTH_DATA_BYTES,
            )?
            .to_vec();
            let signature = bounded(
                addr_of!((*ptr).pbSignature).read(),
                addr_of!((*ptr).cbSignature).read(),
                1,
                MAX_SIGNATURE_BYTES,
            )?
            .to_vec();
            Ok(SignedUsbAssertion {
                credential: credential.to_vec(),
                authenticator_data,
                signature,
            })
        }
    }

    fn copy_prf(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let ptr = self.checked_ptr()?;
        // SAFETY: version 4 supplies the PRF pointer. The guard owns the
        // response and its buffers until the copy completes.
        unsafe {
            let output = addr_of!((*ptr).pHmacSecret).read();
            if output.is_null() {
                return Err(Error::MissingPrf);
            }
            let output = output.read();
            if output.cbFirst != WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH
                || output.pbFirst.is_null()
                || output.cbSecond != 0
            {
                return Err(Error::MissingPrf);
            }
            let mut prf_output = Zeroizing::new([0; 32]);
            prf_output.copy_from_slice(std::slice::from_raw_parts(output.pbFirst, 32));
            Ok(prf_output)
        }
    }
}

impl Drop for NativeAssertion {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: ownership was returned by WebAuthn and is released once.
            unsafe { WebAuthNFreeAssertion(self.0) };
        }
    }
}

/// Caller chooses a lifetime shorter than the guard that owns the OS buffer.
unsafe fn bounded<'a>(
    bytes: *const u8,
    count: u32,
    min: usize,
    max: usize,
) -> Result<&'a [u8], Error> {
    let length = count as usize;
    if bytes.is_null() || !(min..=max).contains(&length) {
        return Err(Error::InvalidAssertion);
    }
    // SAFETY: the caller checked the native response version and owns the
    // buffer reported by the OS. Length is bounded before constructing a slice.
    Ok(unsafe { std::slice::from_raw_parts(bytes, length) })
}

fn success(result: i32) -> Result<(), Error> {
    if result < 0 {
        Err(Error::Native(result))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;

    #[test]
    fn refuses_api_versions_without_reported_transport() {
        assert_eq!(
            require_api(WEBAUTHN_API_VERSION_5),
            Err(Error::UnsupportedApi(5))
        );
        assert_eq!(require_api(WEBAUTHN_API_VERSION_6), Ok(()));
        assert_eq!(require_api(WEBAUTHN_API_VERSION_7), Ok(()));
    }

    #[test]
    fn shared_capture_checks_usb_and_selected_credential_without_prf_output() {
        let mut credential = [1, 2, 3];
        let mut data = [4; MIN_AUTH_DATA_BYTES];
        let mut signature = [5; 64];
        let mut raw = WEBAUTHN_ASSERTION {
            dwVersion: WEBAUTHN_ASSERTION_VERSION_4,
            dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_USB,
            Credential: WEBAUTHN_CREDENTIAL {
                cbId: credential.len() as u32,
                pbId: credential.as_mut_ptr(),
                ..Default::default()
            },
            cbAuthenticatorData: data.len() as u32,
            pbAuthenticatorData: data.as_mut_ptr(),
            cbSignature: signature.len() as u32,
            pbSignature: signature.as_mut_ptr(),
            ..Default::default()
        };
        let assertion = ManuallyDrop::new(NativeAssertion(&mut raw));
        let signed = assertion.copy_signed(&credential).unwrap();
        assert_eq!(
            signed.shared_assertion(),
            SharedAssertion {
                credential: &credential,
                authenticator_data: &data,
                signature: &signature,
            }
        );
        assert!(matches!(assertion.copy_prf(), Err(Error::MissingPrf)));
        assert!(matches!(
            assertion.copy_signed(&[2, 3]),
            Err(Error::WrongCredential)
        ));

        raw.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_NFC;
        let assertion = ManuallyDrop::new(NativeAssertion(&mut raw));
        assert!(matches!(
            assertion.copy_signed(&credential),
            Err(Error::WrongTransport)
        ));
        raw.dwVersion = WEBAUTHN_ASSERTION_VERSION_3;
        let assertion = ManuallyDrop::new(NativeAssertion(&mut raw));
        assert!(matches!(
            assertion.copy_signed(&credential),
            Err(Error::InvalidAssertion)
        ));

        let mut secret = [6; 32];
        let mut output = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: secret.len() as u32,
            pbFirst: secret.as_mut_ptr(),
            ..Default::default()
        };
        raw.dwVersion = WEBAUTHN_ASSERTION_VERSION_4;
        raw.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
        raw.pHmacSecret = &mut output;
        let assertion = ManuallyDrop::new(NativeAssertion(&mut raw));
        assert_eq!(*assertion.copy_prf().unwrap(), secret);
    }
}
