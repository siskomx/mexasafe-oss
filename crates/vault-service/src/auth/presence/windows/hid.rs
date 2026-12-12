//! Open the FIDO HID interface on one exact native device instance.

use std::{
    io,
    mem::size_of_val,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    time::Instant,
};

use windows_sys::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::{
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_ListW,
                CM_Get_Device_Interface_PropertyW, CR_SUCCESS, MAX_DEVICE_ID_LEN,
            },
            HumanInterfaceDevice::{
                HIDP_CAPS, HIDP_STATUS_SUCCESS, HidD_FreePreparsedData, HidD_GetHidGuid,
                HidD_GetPreparsedData, HidP_GetCaps, PHIDP_PREPARSED_DATA,
            },
            Properties::{DEVPKEY_Device_InstanceId, DEVPROP_TYPE_STRING},
        },
        Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
    },
    core::GUID,
};

use super::{Error, Registration};
use crate::auth::presence::ctaphid::{self, Channel, Command, Progress, REPORT_BYTES};
use zeroize::{Zeroize, Zeroizing};

mod report_io;

const MAX_INTERFACE_UNITS: usize = 32_768;
const FIDO_USAGE_PAGE: u16 = 0xf1d0;
const FIDO_USAGE: u16 = 1;

/// One qualified HID connection candidate. Unregistration precedes handle
/// closure. A device-specific capture must use this same open handle.
pub struct FidoDevice {
    removal: Registration,
    handle: OwnedHandle,
    channel: Option<Channel>,
}

impl FidoDevice {
    pub(super) fn open(
        instance: &[u16; MAX_DEVICE_ID_LEN as usize],
        deadline: Instant,
    ) -> Result<Self, Error> {
        Self::from_handle(Self::open_handle(instance, deadline)?, deadline)
    }

    pub(super) fn open_handle(
        instance: &[u16; MAX_DEVICE_ID_LEN as usize],
        deadline: Instant,
    ) -> Result<OwnedHandle, Error> {
        let mut guid = GUID::default();
        // SAFETY: Windows writes a GUID to the live output.
        unsafe { HidD_GetHidGuid(&mut guid) };
        let mut list = vec![0u16; MAX_INTERFACE_UNITS];
        // SAFETY: the exact instance ID is terminated and list is writable
        // for the supplied number of UTF-16 units.
        let status = unsafe {
            CM_Get_Device_Interface_ListW(
                &guid,
                instance.as_ptr(),
                list.as_mut_ptr(),
                list.len() as u32,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if status != CR_SUCCESS {
            return Err(Error::DeviceLookup(status));
        }
        let paths = interface_paths(&list)?;
        let mut selected = None;
        for path in paths {
            if Instant::now() >= deadline {
                return Err(Error::ConnectionEnded);
            }
            check_instance(path, instance)?;
            let metadata = open(path, 0)?;
            if fido_report_shape(&capabilities(&metadata)?) {
                if selected.is_some() {
                    return Err(Error::AmbiguousInterface);
                }
                selected = Some(path);
            }
        }
        let path = selected.ok_or(Error::InvalidDevice)?;
        let handle = open(path, GENERIC_READ | GENERIC_WRITE)?;
        check_instance(path, instance)?;
        Ok(handle)
    }

    pub(super) fn from_handle(handle: OwnedHandle, deadline: Instant) -> Result<Self, Error> {
        let removal = Registration::for_handle(handle.as_handle())?;
        if !fido_report_shape(&capabilities(&handle)?)
            || removal.change() != 0
            || Instant::now() >= deadline
        {
            return Err(Error::ConnectionEnded);
        }
        Ok(Self {
            removal,
            handle,
            channel: None,
        })
    }

    /// Negotiate a CTAP2 channel with a fresh nonce on this exact handle.
    pub fn initialize(&mut self, deadline: Instant) -> Result<(), Error> {
        self.initialize_until(deadline, &|| false)
    }

    pub(super) fn initialize_until(
        &mut self,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        self.channel = None;
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
        let mut response = Zeroizing::new([0; 17]);
        let used = self.exchange(
            Channel::BROADCAST,
            Command::Init,
            &nonce,
            &mut *response,
            deadline,
            cancelled,
        )?;
        self.channel =
            Some(ctaphid::initialized_channel(&nonce, &response[..used]).map_err(Error::Framing)?);
        Ok(())
    }

    /// Send one command on this handle's negotiated channel. The caller
    /// owns the zeroizing response buffer and parses the CTAP response.
    pub fn transact_cbor(
        &mut self,
        request: &[u8],
        response: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, Error> {
        self.transact_cbor_until(request, response, deadline, &|| false)
    }

    pub(super) fn transact_cbor_until(
        &mut self,
        request: &[u8],
        response: &mut [u8],
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, Error> {
        response.zeroize();
        let channel = self
            .channel
            .take()
            .ok_or(Error::Framing(ctaphid::Error::InvalidChannel))?;
        match self.exchange(
            channel,
            Command::Cbor,
            request,
            response,
            deadline,
            cancelled,
        ) {
            Ok(length) => {
                self.channel = Some(channel);
                Ok(length)
            }
            Err(error) => {
                response.zeroize();
                Err(error)
            }
        }
    }

    fn exchange(
        &self,
        channel: Channel,
        command: Command,
        request: &[u8],
        response: &mut [u8],
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, Error> {
        let removed = || self.change() != 0 || cancelled();
        let mut receiver =
            ctaphid::Receiver::new(channel, command, response).map_err(Error::Framing)?;
        for report in ctaphid::Reports::new(channel, command, request).map_err(Error::Framing)? {
            report_io::write(self.handle.as_handle(), &report, deadline, removed)?;
        }
        let mut report = Zeroizing::new([0; REPORT_BYTES]);
        loop {
            report_io::read(self.handle.as_handle(), &mut report, deadline, removed)?;
            if receiver.push(&report).map_err(Error::Framing)? == Progress::Complete {
                return receiver
                    .payload()
                    .map(<[u8]>::len)
                    .ok_or(Error::Framing(ctaphid::Error::UnexpectedPacket));
            }
        }
    }

    pub(super) fn change(&self) -> u32 {
        self.removal.change()
    }
}

fn interface_paths(mut list: &[u16]) -> Result<Vec<&[u16]>, Error> {
    let mut result = Vec::new();
    loop {
        let end = list
            .iter()
            .position(|unit| *unit == 0)
            .ok_or(Error::InvalidDevice)?;
        if end == 0 {
            if list.iter().any(|unit| *unit != 0) {
                return Err(Error::InvalidDevice);
            }
            return Ok(result);
        }
        let (path, rest) = list.split_at(end + 1);
        result.push(path);
        list = rest;
    }
}

fn check_instance(path: &[u16], expected: &[u16; MAX_DEVICE_ID_LEN as usize]) -> Result<(), Error> {
    let mut actual = [0u16; MAX_DEVICE_ID_LEN as usize];
    let mut size = size_of_val(&actual) as u32;
    let mut kind = 0;
    // SAFETY: path is terminated in the enumerated list and actual is
    // aligned and writable through the native call.
    let status = unsafe {
        CM_Get_Device_Interface_PropertyW(
            path.as_ptr(),
            &DEVPKEY_Device_InstanceId,
            &mut kind,
            actual.as_mut_ptr().cast(),
            &mut size,
            0,
        )
    };
    if status != CR_SUCCESS {
        return Err(Error::DeviceLookup(status));
    }
    let expected_units = expected
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(Error::InvalidDevice)?
        + 1;
    if kind != DEVPROP_TYPE_STRING
        || size as usize != expected_units * 2
        || !same_instance(&actual[..expected_units], &expected[..expected_units])
    {
        return Err(Error::InvalidDevice);
    }
    Ok(())
}

fn same_instance(actual: &[u16], expected: &[u16]) -> bool {
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(&left, &right)| {
            left == right
                || matches!((u8::try_from(left), u8::try_from(right)),
            (Ok(left), Ok(right)) if left.eq_ignore_ascii_case(&right))
        })
}

fn open(path: &[u16], access: u32) -> Result<OwnedHandle, Error> {
    // SAFETY: path is a terminated interface name returned by Config Manager.
    // Null security attributes make the returned handle non-inheritable.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: Windows transferred ownership of the live handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

struct Preparsed(PHIDP_PREPARSED_DATA);

impl Drop for Preparsed {
    fn drop(&mut self) {
        // SAFETY: the successful HidD query transferred this allocation.
        unsafe { HidD_FreePreparsedData(self.0) };
    }
}

fn capabilities(handle: &OwnedHandle) -> Result<HIDP_CAPS, Error> {
    let mut raw = Default::default();
    // SAFETY: the device handle is live and raw receives a native result.
    if !unsafe { HidD_GetPreparsedData(handle.as_raw_handle(), &mut raw) } {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let parsed = Preparsed(raw);
    let mut caps = HIDP_CAPS::default();
    // SAFETY: parsed owns the HID data and caps is writable.
    if unsafe { HidP_GetCaps(parsed.0, &mut caps) } != HIDP_STATUS_SUCCESS {
        return Err(Error::InvalidDevice);
    }
    Ok(caps)
}

fn fido_report_shape(caps: &HIDP_CAPS) -> bool {
    caps.UsagePage == FIDO_USAGE_PAGE
        && caps.Usage == FIDO_USAGE
        && usize::from(caps.InputReportByteLength) == REPORT_BYTES
        && usize::from(caps.OutputReportByteLength) == REPORT_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reports the attached native HID inventory for the physical-key qualification"]
    fn physical_key_qualification_hid_inventory() {
        // ADR 0776: use the broker's HID shape check without opening an authentication channel.
        let mut guid = GUID::default();
        let mut list = vec![0u16; MAX_INTERFACE_UNITS];
        // SAFETY: Windows receives a writable GUID and a matching UTF-16 buffer.
        // A null instance selects all present interfaces for this diagnostic.
        let status = unsafe {
            HidD_GetHidGuid(&mut guid);
            CM_Get_Device_Interface_ListW(
                &guid,
                null(),
                list.as_mut_ptr(),
                list.len() as u32,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        assert_eq!(status, CR_SUCCESS);
        let paths = interface_paths(&list).unwrap();
        let mut fido = 0;
        let mut unreadable = 0;
        for path in &paths {
            match open(path, 0).and_then(|handle| capabilities(&handle)) {
                Ok(caps) => fido += usize::from(fido_report_shape(&caps)),
                Err(_) => unreadable += 1,
            }
        }
        println!(
            "HID interfaces={} qualified-fido={fido} unreadable={unreadable}",
            paths.len()
        );
    }

    #[test]
    fn enumeration_requires_terminated_unambiguous_interface_entries() {
        assert_eq!(interface_paths(&[0, 0]).unwrap().len(), 0);
        assert_eq!(
            interface_paths(&[1, 0, 2, 0, 0]).unwrap(),
            [&[1, 0][..], &[2, 0][..]]
        );
        assert!(interface_paths(&[1, 0]).is_err());
        assert!(interface_paths(&[1, 0, 0, 2]).is_err());
    }

    #[test]
    fn fido_profile_requires_the_expected_usage_and_report_size() {
        let mut caps = HIDP_CAPS {
            UsagePage: FIDO_USAGE_PAGE,
            Usage: FIDO_USAGE,
            InputReportByteLength: REPORT_BYTES as u16,
            OutputReportByteLength: REPORT_BYTES as u16,
            ..Default::default()
        };
        assert!(fido_report_shape(&caps));
        caps.OutputReportByteLength = 64;
        assert!(!fido_report_shape(&caps));
        caps.OutputReportByteLength = REPORT_BYTES as u16;
        caps.UsagePage = 1;
        assert!(!fido_report_shape(&caps));
    }

    #[test]
    fn exact_device_instance_ignores_ascii_case_only() {
        let units = |name: &str| name.encode_utf16().collect::<Vec<_>>();
        assert!(same_instance(
            &units("HID\\VID_1050\0"),
            &units("hid\\vid_1050\0")
        ));
        assert!(!same_instance(
            &units("HID\\VID_1050\0"),
            &units("HID\\VID_1051\0")
        ));
    }
}
