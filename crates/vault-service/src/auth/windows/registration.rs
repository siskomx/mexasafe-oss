//! Capture WebAuthn creation output for later service verification.

use std::{
    num::NonZeroUsize,
    ptr::{addr_of, null, null_mut},
    time::Duration,
};

use vault_protocol::prompt::MAX_AUTH_DATA_BYTES;
use windows_sys::Win32::Networking::WindowsWebServices::*;

use crate::auth::{
    MAX_CREDENTIAL_BYTES,
    prompt_cancel::RemoteCancellation,
    registration::{MAX_ATTESTATION_BYTES, MIN_ATTESTED_DATA, Request, check_authenticator_data},
};

use super::{
    Cancellation, Error, api_version, bounded, prompt_parameters, request_cancellable, require_api,
    success,
};

pub struct RegistrationCapture {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// Cancel the creation operation when the authenticated service relay ends.
pub fn request_relayed_usb_registration(
    owner_window: NonZeroUsize,
    request: &Request,
    timeout: Duration,
    approval: &RemoteCancellation,
) -> Result<RegistrationCapture, Error> {
    request_cancellable(
        |cancellation| request_usb_registration(owner_window, request, timeout, cancellation),
        |wait| approval.approval_ended(wait),
    )
}

/// Run in the trusted interactive management prompt with its own window.
/// The caller supplies a fresh cancellation ID for this operation. The
/// resulting USB and PRF reports are candidate data. The service must verify
/// attestation, authorization and a fresh PRF assertion before enrollment.
pub fn request_usb_registration(
    owner_window: NonZeroUsize,
    request: &Request,
    timeout: Duration,
    cancellation: &Cancellation,
) -> Result<RegistrationCapture, Error> {
    require_api(api_version())?;
    let (hwnd, milliseconds) = prompt_parameters(owner_window, timeout)?;
    let rp_id = wide(request.rp_id());
    let rp_name = wide("Mexasafe");
    let user_name = wide(request.label());
    let mut principal = request.principal().0;
    let mut client_bytes = request.client_data().to_vec();
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: rp_id.as_ptr(),
        pwszName: rp_name.as_ptr(),
        pwszIcon: null(),
    };
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: principal.len() as u32,
        pbId: principal.as_mut_ptr(),
        pwszName: user_name.as_ptr(),
        pwszIcon: null(),
        pwszDisplayName: user_name.as_ptr(),
    };
    let mut algorithm = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    };
    let algorithms = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &mut algorithm,
    };
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: client_bytes.len() as u32,
        pbClientDataJSON: client_bytes.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut cancellation_id = cancellation.0;
    let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: milliseconds,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
        pCancellationId: &mut cancellation_id,
        bEnablePrf: 1,
        ..Default::default()
    };
    let mut raw = null_mut();
    // SAFETY: every native input and its referenced storage remain live
    // through the synchronous call. WebAuthn owns the returned allocation.
    let result = unsafe {
        WebAuthNAuthenticatorMakeCredential(
            hwnd,
            &rp,
            &user,
            &algorithms,
            &client,
            &options,
            &mut raw,
        )
    };
    let returned = NativeAttestation(raw);
    success(result)?;
    returned.copy_for(request)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

struct NativeAttestation(*mut WEBAUTHN_CREDENTIAL_ATTESTATION);

impl NativeAttestation {
    fn copy_for(&self, request: &Request) -> Result<RegistrationCapture, Error> {
        let ptr = self.0;
        if ptr.is_null() {
            return Err(Error::InvalidRegistration);
        }
        // SAFETY: all native response versions expose dwVersion first.
        let version = unsafe { addr_of!((*ptr).dwVersion).read() };
        if version < WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5 {
            return Err(Error::InvalidRegistration);
        }
        // SAFETY: version 5 supplies all fields accessed here. Retain the
        // owning guard through the copies.
        unsafe {
            if addr_of!((*ptr).dwUsedTransport).read() != WEBAUTHN_CTAP_TRANSPORT_USB {
                return Err(Error::WrongTransport);
            }
            // Some USB keys return PRF in the confirmation assertion even
            // when Windows reports it disabled at registration.
            let credential_id = bounded(
                addr_of!((*ptr).pbCredentialId).read(),
                addr_of!((*ptr).cbCredentialId).read(),
                1,
                MAX_CREDENTIAL_BYTES,
            )
            .map_err(|_| Error::InvalidRegistration)?;
            let authenticator_data = bounded(
                addr_of!((*ptr).pbAuthenticatorData).read(),
                addr_of!((*ptr).cbAuthenticatorData).read(),
                MIN_ATTESTED_DATA,
                MAX_AUTH_DATA_BYTES,
            )
            .map_err(|_| Error::InvalidRegistration)?;
            check_authenticator_data(request, credential_id, authenticator_data)
                .ok_or(Error::InvalidRegistration)?;
            let attestation_object = bounded(
                addr_of!((*ptr).pbAttestationObject).read(),
                addr_of!((*ptr).cbAttestationObject).read(),
                1,
                MAX_ATTESTATION_BYTES,
            )
            .map_err(|_| Error::InvalidRegistration)?;
            Ok(RegistrationCapture {
                credential_id: credential_id.to_vec(),
                authenticator_data: authenticator_data.to_vec(),
                attestation_object: attestation_object.to_vec(),
            })
        }
    }
}

impl Drop for NativeAttestation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: release the WebAuthn-owned result exactly once.
            unsafe { WebAuthNFreeCredentialAttestation(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::mem::ManuallyDrop;
    use vault_core::policy::PrincipalId;

    #[test]
    fn native_registration_requires_usb_and_bounds_the_capture() {
        let request = Request::new(
            "vault.example.invalid",
            PrincipalId([1; 16]),
            "Owner",
            [2; 32],
        )
        .unwrap();
        let mut credential = [3];
        let mut data = [0; MIN_ATTESTED_DATA];
        data[..32].copy_from_slice(&Sha256::digest(request.rp_id()));
        data[32] = 0x45;
        data[54..].copy_from_slice(&[1, 3, 0xa5]);
        let mut object = [0xa3];
        let mut raw = WEBAUTHN_CREDENTIAL_ATTESTATION {
            dwVersion: WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5,
            dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_USB,
            bPrfEnabled: 1,
            pbCredentialId: credential.as_mut_ptr(),
            cbCredentialId: credential.len() as u32,
            pbAuthenticatorData: data.as_mut_ptr(),
            cbAuthenticatorData: data.len() as u32,
            pbAttestationObject: object.as_mut_ptr(),
            cbAttestationObject: object.len() as u32,
            ..Default::default()
        };
        let capture = |raw: &mut WEBAUTHN_CREDENTIAL_ATTESTATION| {
            // The synthetic stack allocation must never reach the native free.
            ManuallyDrop::new(NativeAttestation(raw)).copy_for(&request)
        };
        assert_eq!(capture(&mut raw).unwrap().credential_id, credential);
        raw.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4;
        assert!(matches!(capture(&mut raw), Err(Error::InvalidRegistration)));
        raw.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5;
        raw.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_NFC;
        assert!(matches!(capture(&mut raw), Err(Error::WrongTransport)));
        raw.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
        raw.bPrfEnabled = 0;
        assert_eq!(capture(&mut raw).unwrap().credential_id, credential);
        raw.cbAttestationObject = MAX_ATTESTATION_BYTES as u32 + 1;
        assert!(matches!(capture(&mut raw), Err(Error::InvalidRegistration)));
    }
}
