//! Monitor an exact Config Manager instance supplied by a qualified adapter.

use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::null_mut,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Instant,
};

use vault_core::storage::envelope::RecipientIdentity;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CM_NOTIFY_ACTION,
    CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED, CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE,
    CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0, CM_NOTIFY_FILTER_0_1,
    CM_NOTIFY_FILTER_0_2, CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE, CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE,
    CM_Register_Notification, CM_Unregister_Notification, CR_SUCCESS, DN_HAS_PROBLEM, DN_STARTED,
    HCMNOTIFICATION, MAX_DEVICE_ID_LEN,
};

use super::{Connection, Monitor};
use crate::{
    auth::{InputError, ledger::CurrentEnrollment, verify},
    coordinator::Coordinator,
};

mod hid;
pub use hid::FidoDevice;

const REMOVED: u32 = 1;
const CHANGED: u32 = 2;

#[derive(Debug)]
pub enum Error {
    InvalidDevice,
    AmbiguousInterface,
    DeviceLookup(u32),
    Framing(super::ctaphid::Error),
    Helper(String),
    ShortReport,
    Io(io::Error),
    Registration(u32),
    ConnectionEnded,
    MonitorUnavailable,
    Entropy(getrandom::Error),
    Request(InputError),
    Assertion(super::ctap_assertion::Error),
    Proof(verify::Error),
    Monitor(super::Error),
}

/// A one-shot device association whose native removal watch began before
/// the device-bound proof. The queue carries the same watch to activation.
pub struct QualifiedAssociation {
    recipient: RecipientIdentity,
    native: Registration,
    device: FidoDevice,
    instance: Box<[u16; MAX_DEVICE_ID_LEN as usize]>,
    deadline: Instant,
}

impl QualifiedAssociation {
    /// Capture a fresh assertion directly on the watched FIDO handle.
    /// This candidate profile requires the device's built-in verification.
    pub fn qualify(
        enrollment: &CurrentEnrollment,
        instance_id: &str,
        deadline: Instant,
    ) -> Result<Self, Error> {
        Self::qualify_until(
            enrollment,
            instance_id,
            deadline,
            super::DeviceAssociation::BuiltInVerification,
            &|| false,
        )
    }

    pub(crate) fn qualify_until(
        enrollment: &CurrentEnrollment,
        instance_id: &str,
        deadline: Instant,
        mode: super::DeviceAssociation,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::qualify_with_device(
            enrollment,
            instance_id,
            deadline,
            mode,
            cancelled,
            |instance| FidoDevice::open(instance, deadline),
        )
    }

    pub(crate) fn qualify_with_device(
        enrollment: &CurrentEnrollment,
        instance_id: &str,
        deadline: Instant,
        mode: super::DeviceAssociation,
        cancelled: &dyn Fn() -> bool,
        device: impl FnOnce(&[u16; MAX_DEVICE_ID_LEN as usize]) -> Result<FidoDevice, Error>,
    ) -> Result<Self, Error> {
        if cancelled() {
            return Err(Error::ConnectionEnded);
        }
        let instance = instance_id_buffer(instance_id)?;
        let native = Registration::for_instance(instance)?;
        check_connection(&native, &instance, deadline)?;
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(Error::Entropy)?;
        let request = enrollment.request(challenge).map_err(Error::Request)?;
        let mut device = device(&instance)?;
        check_connection(&native, &instance, deadline)?;
        device.initialize_until(deadline, cancelled)?;
        let command = super::ctap_assertion::encode(&request, mode);
        let mut response = zeroize::Zeroizing::new([0; super::ctap_assertion::MAX_RESPONSE_BYTES]);
        let used = device.transact_cbor_until(&command, response.as_mut(), deadline, cancelled)?;
        let capture = super::ctap_assertion::decode(&response[..used], request.credential_id())
            .map_err(Error::Assertion)?;
        let recipient =
            super::verify_association_proof(enrollment, challenge, &request, capture, mode)
                .map_err(Error::Proof)?;
        // ADR 0766 stage 6: the association proof is a touch like any other.
        crate::host::record_hardware_approval([0; 16], "association");
        check_connection(&native, &instance, deadline)?;
        if device.change() != 0 || cancelled() {
            return Err(Error::ConnectionEnded);
        }
        Ok(Self {
            recipient,
            native,
            device,
            instance: Box::new(instance),
            deadline,
        })
    }

    pub fn recipient(&self) -> RecipientIdentity {
        self.recipient
    }
}

pub(crate) fn open_helper_handle(instance: &str, deadline: Instant) -> Result<OwnedHandle, Error> {
    FidoDevice::open_handle(&instance_id_buffer(instance)?, deadline)
}

pub(crate) fn attach_helper_handle(
    handle: OwnedHandle,
    deadline: Instant,
) -> Result<FidoDevice, Error> {
    FidoDevice::from_handle(handle, deadline)
}

fn check_connection(
    native: &Registration,
    instance: &[u16; MAX_DEVICE_ID_LEN as usize],
    deadline: Instant,
) -> Result<(), Error> {
    if Instant::now() >= deadline
        || native.change() != 0
        || !is_started(instance)
        || native.change() != 0
        || Instant::now() >= deadline
    {
        return Err(Error::ConnectionEnded);
    }
    Ok(())
}

fn instance_id_buffer(instance_id: &str) -> Result<[u16; MAX_DEVICE_ID_LEN as usize], Error> {
    let mut instance = [0; MAX_DEVICE_ID_LEN as usize];
    let mut units = instance_id.encode_utf16();
    let mut written = 0;
    for (destination, value) in instance
        .iter_mut()
        .take(MAX_DEVICE_ID_LEN as usize - 1)
        .zip(&mut units)
    {
        if value == 0 {
            return Err(Error::InvalidDevice);
        }
        *destination = value;
        written += 1;
    }
    if written == 0 || units.next().is_some() {
        return Err(Error::InvalidDevice);
    }
    Ok(instance)
}

pub struct DeviceWatch {
    native: Registration,
    connection: Connection,
    instance: [u16; MAX_DEVICE_ID_LEN as usize],
}

impl DeviceWatch {
    /// Publish a live association, preserving its original native watch.
    pub fn register(
        authority: &Coordinator,
        monitor: &Mutex<Monitor>,
        association: QualifiedAssociation,
    ) -> Result<Self, Error> {
        let QualifiedAssociation {
            recipient,
            native,
            device,
            instance,
            deadline,
        } = association;
        check_connection(&native, &instance, deadline)?;
        if device.change() != 0 {
            return Err(Error::ConnectionEnded);
        }
        drop(device);
        check_connection(&native, &instance, deadline)?;
        let connection = {
            let mut monitor = monitor.lock().map_err(|_| Error::MonitorUnavailable)?;
            if Instant::now() >= deadline || native.change() != 0 {
                return Err(Error::ConnectionEnded);
            }
            monitor
                .register(authority, recipient)
                .map_err(Error::Monitor)?
        };
        let watch = Self {
            native,
            connection,
            instance: *instance,
        };
        watch.refresh(authority, monitor)?;
        Ok(watch)
    }

    pub(crate) fn invalidate(
        &self,
        authority: &Coordinator,
        monitor: &mut Monitor,
    ) -> Result<(), super::Error> {
        monitor.failed(authority, self.connection)
    }

    /// Call from a service-owned device worker before the current lease ends.
    /// A disconnect/reconnect notification invalidates the watch permanently.
    pub fn refresh(&self, authority: &Coordinator, monitor: &Mutex<Monitor>) -> Result<(), Error> {
        let started = self.native.change() == 0 && is_started(&self.instance);
        let mut monitor = monitor.lock().map_err(|_| Error::MonitorUnavailable)?;
        match self.native.change() {
            0 if started => monitor
                .confirmed(authority, self.connection)
                .map_err(Error::Monitor),
            REMOVED => {
                monitor
                    .removed(authority, self.connection)
                    .map_err(Error::Monitor)?;
                Err(Error::ConnectionEnded)
            }
            _ => {
                monitor
                    .failed(authority, self.connection)
                    .map_err(Error::Monitor)?;
                Err(Error::ConnectionEnded)
            }
        }
    }
}

// ADR 0776: exercise the native removal callback with a software-approved
// disposable workspace. Real credential qualification stays in DeviceWatch.
#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) struct FidoRemovalFixture(Registration);

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
impl FidoRemovalFixture {
    pub(crate) fn watch(instance_id: &str, deadline: Instant) -> Result<Self, Error> {
        let instance = instance_id_buffer(instance_id)?;
        let watch = Registration::for_instance(instance)?;
        check_connection(&watch, &instance, deadline)?;
        Ok(Self(watch))
    }

    pub(crate) fn removed(&self) -> Result<bool, Error> {
        match self.0.change() {
            REMOVED => Ok(true),
            0 => Ok(false),
            _ => Err(Error::ConnectionEnded),
        }
    }
}

struct Registration {
    handle: HCMNOTIFICATION,
    change: Option<Box<AtomicU32>>,
}

// SAFETY: Config Manager permits unregistering outside the callback thread.
// The only callback-accessed state is a boxed atomic, with a stable address
// across moves. Drop waits for callbacks through native unregistration.
unsafe impl Send for Registration {}

impl Registration {
    fn for_instance(instance: [u16; MAX_DEVICE_ID_LEN as usize]) -> Result<Self, Error> {
        let filter = CM_NOTIFY_FILTER {
            cbSize: size_of::<CM_NOTIFY_FILTER>() as u32,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE,
            u: CM_NOTIFY_FILTER_0 {
                DeviceInstance: CM_NOTIFY_FILTER_0_2 {
                    InstanceId: instance,
                },
            },
            ..Default::default()
        };
        Self::new(filter)
    }

    fn for_handle(handle: BorrowedHandle<'_>) -> Result<Self, Error> {
        Self::new(CM_NOTIFY_FILTER {
            cbSize: size_of::<CM_NOTIFY_FILTER>() as u32,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE,
            u: CM_NOTIFY_FILTER_0 {
                DeviceHandle: CM_NOTIFY_FILTER_0_1 {
                    hTarget: handle.as_raw_handle(),
                },
            },
            ..Default::default()
        })
    }

    fn new(filter: CM_NOTIFY_FILTER) -> Result<Self, Error> {
        let change = Box::new(AtomicU32::new(0));
        let mut handle = null_mut();
        // SAFETY: the filter and output are live. The boxed atomic remains
        // stable until successful unregistration, or is retained on failure.
        let result = unsafe {
            CM_Register_Notification(
                &filter,
                (&raw const *change).cast(),
                Some(notification),
                &mut handle,
            )
        };
        if result != CR_SUCCESS {
            return Err(Error::Registration(result));
        }
        Ok(Self {
            handle,
            change: Some(change),
        })
    }

    fn change(&self) -> u32 {
        self.change
            .as_ref()
            .map_or(CHANGED, |change| change.load(Ordering::Acquire))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: not called on the callback thread. Successful
        // unregistration waits for outstanding callbacks to finish.
        if unsafe { CM_Unregister_Notification(self.handle) } != CR_SUCCESS
            && let Some(change) = self.change.take()
        {
            // Windows may still own the callback context after a failure.
            let _ = Box::leak(change);
        }
    }
}

unsafe extern "system" fn notification(
    _handle: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    _data: *const CM_NOTIFY_EVENT_DATA,
    _size: u32,
) -> u32 {
    let change = if matches!(
        action,
        CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED | CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE
    ) {
        REMOVED
    } else {
        CHANGED
    };
    // SAFETY: registration keeps this atomic live throughout callback lifetime.
    let state = unsafe { &*context.cast::<AtomicU32>() };
    let _ = state.compare_exchange(0, change, Ordering::Release, Ordering::Relaxed);
    0
}

fn is_started(instance: &[u16; MAX_DEVICE_ID_LEN as usize]) -> bool {
    let mut node = 0;
    let mut status = 0;
    let mut problem = 0;
    // SAFETY: the instance ID is terminated within its live buffer and all
    // output slots are writable for these synchronous Config Manager calls.
    unsafe {
        CM_Locate_DevNodeW(&mut node, instance.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS
            && CM_Get_DevNode_Status(&mut status, &mut problem, node, 0) == CR_SUCCESS
            && status & (DN_STARTED | DN_HAS_PROBLEM) == DN_STARTED
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable session and interactive removal of a physical FIDO key"]
fn physical_device_removal_revokes_a_test_session() {
    use super::tests::fixture;
    use crate::{
        coordinator::{AuthenticationEvidence, DocumentTarget},
        sessions::RevokeReason,
    };
    use std::{thread, time::Duration};

    let selected = std::env::var("MEXASAFE_TEST_FIDO_INSTANCE").unwrap();
    let instance = instance_id_buffer(&selected).unwrap();
    let native = Registration::for_instance(instance).unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    check_connection(&native, &instance, deadline).unwrap();

    let (authority, recipient, intent) = fixture();
    let mut monitor = Monitor::new(1, 60_000).unwrap();
    let connection = monitor.register(&authority, recipient).unwrap();
    let attempt = authority
        .begin_authentication(u64::MAX, intent.clone())
        .unwrap();
    let observed = monitor
        .observe(
            &authority,
            attempt.session,
            recipient,
            intent.presence_profile,
        )
        .unwrap();
    authority
        .activate(
            attempt.session,
            AuthenticationEvidence {
                challenge: attempt.challenge,
                execution: intent.execution,
                credential: recipient.record_id,
                presence_profile: observed.profile,
                presence_valid_until: observed.valid_until,
            },
        )
        .unwrap();
    let target = DocumentTarget {
        session: attempt.session,
        vault: recipient.vault,
        resource: intent.resources[0],
    };
    assert!(authority.authorize_view(intent.execution, target).is_ok());
    let watch = DeviceWatch {
        native,
        connection,
        instance,
    };
    let monitor = Mutex::new(monitor);
    println!("Ready: a synthetic session can read. Unplug the selected FIDO key.");
    while watch.native.change() == 0 {
        assert!(
            Instant::now() < deadline,
            "no device notification before timeout"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        watch.native.change(),
        REMOVED,
        "expected a Windows removal notification"
    );
    assert!(matches!(
        watch.refresh(&authority, &monitor),
        Err(Error::ConnectionEnded)
    ));
    assert!(authority.authorize_view(intent.execution, target).is_err());
    assert_eq!(
        authority.pending_cleanup().unwrap(),
        [(target.session, RevokeReason::KeyRemoved)]
    );
    println!("Native removal revoked the synthetic session with KeyRemoved; reads were denied.");
}
