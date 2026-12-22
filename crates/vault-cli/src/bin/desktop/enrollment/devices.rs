//! Read display metadata for connected FIDO HID interfaces without opening a CTAP session.

use std::{
    collections::BTreeMap,
    mem::size_of_val,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};

use vault_protocol::broker::valid_instance_id;
use windows_sys::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::{
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_DevNode_PropertyW,
                CM_Get_Device_Interface_ListW, CM_Get_Device_Interface_PropertyW,
                CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_SUCCESS, MAX_DEVICE_ID_LEN,
            },
            HumanInterfaceDevice::{
                HIDP_CAPS, HIDP_STATUS_SUCCESS, HidD_FreePreparsedData, HidD_GetHidGuid,
                HidD_GetPreparsedData, HidD_GetProductString, HidP_GetCaps, PHIDP_PREPARSED_DATA,
            },
            Properties::{
                DEVPKEY_Device_HardwareIds, DEVPKEY_Device_InstanceId, DEVPROP_TYPE_STRING,
                DEVPROP_TYPE_STRING_LIST,
            },
        },
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    },
    core::GUID,
};

const MAX_INTERFACE_UNITS: usize = 32_768;
const MAX_KEYS: usize = 32;
const FIDO_USAGE_PAGE: u16 = 0xf1d0;
const FIDO_USAGE: u16 = 1;
const FIDO_REPORT_BYTES: u16 = 65;
pub(super) const TOO_MANY: &str =
    "Too many security keys are connected. Disconnect unused keys and try again.";
pub(super) const UNAVAILABLE: &str = "Windows could not list connected security keys.";

pub(crate) struct ConnectedKey {
    pub instance: String,
    pub label: String,
}

pub(super) fn list(assisted: bool) -> Result<Vec<ConnectedKey>, &'static str> {
    let mut guid = GUID::default();
    // SAFETY: The GUID output is writable.
    unsafe { HidD_GetHidGuid(&mut guid) };
    let mut list = vec![0u16; MAX_INTERFACE_UNITS];
    // SAFETY: A null device ID lists the present interfaces in this class.
    // The buffer is writable for the indicated number of UTF-16 units.
    let status = unsafe {
        CM_Get_Device_Interface_ListW(
            &guid,
            null(),
            list.as_mut_ptr(),
            list.len() as u32,
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
        )
    };
    if status != CR_SUCCESS {
        return Err(UNAVAILABLE);
    }
    let mut devices = BTreeMap::new();
    let mut rest = list.as_slice();
    loop {
        let end = rest.iter().position(|&unit| unit == 0).ok_or(UNAVAILABLE)?;
        if end == 0 {
            if !rest.iter().all(|&unit| unit == 0) {
                return Err(UNAVAILABLE);
            }
            return Ok(devices.into_values().flatten().collect());
        }
        let (path, next) = rest.split_at(end + 1);
        if let Some(device) =
            read_key(path).or_else(|| assisted.then(|| assisted_candidate(path)).flatten())
        {
            devices
                .entry(device.instance.to_ascii_uppercase())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(device));
            if devices.len() > MAX_KEYS {
                return Err(TOO_MANY);
            }
        }
        rest = next;
    }
}

fn assisted_candidate(path: &[u16]) -> Option<ConnectedKey> {
    let instance = instance_id(path)?;
    let id: Vec<_> = instance.encode_utf16().chain([0]).collect();
    let mut node = 0;
    let mut hardware_ids = [0u16; 512];
    let mut bytes = size_of_val(&hardware_ids) as u32;
    let mut kind = 0;
    // SAFETY: The instance is terminated and Windows receives a writable property buffer.
    let status = unsafe {
        if CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS {
            return None;
        }
        CM_Get_DevNode_PropertyW(
            node,
            &DEVPKEY_Device_HardwareIds,
            &mut kind,
            hardware_ids.as_mut_ptr().cast(),
            &mut bytes,
            0,
        )
    };
    if status != CR_SUCCESS || kind != DEVPROP_TYPE_STRING_LIST || bytes % 2 != 0 {
        return None;
    }
    let ids = hardware_ids
        .get(..bytes as usize / 2)?
        .strip_suffix(&[0, 0])?;
    // This only offers a candidate. The elevated helper checks the actual HID and the broker verifies the enrolled credential.
    ids.split(|&unit| unit == 0)
        .any(|entry| {
            String::from_utf16(entry)
                .is_ok_and(|id| id.eq_ignore_ascii_case("HID_DEVICE_UP:F1D0_U:0001"))
        })
        .then(|| ConnectedKey {
            instance,
            label: "External FIDO security key".into(),
        })
}

fn read_key(path: &[u16]) -> Option<ConnectedKey> {
    // SAFETY: The interface path comes from Windows and includes its terminator.
    // Access zero requests metadata without reading or writing HID reports.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: CreateFileW transferred a valid handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut raw = Default::default();
    // SAFETY: The metadata handle is live and raw receives the HID allocation.
    if !unsafe { HidD_GetPreparsedData(handle.as_raw_handle(), &mut raw) } {
        return None;
    }
    let parsed = Preparsed(raw);
    let mut caps = HIDP_CAPS::default();
    // SAFETY: The preparsed data remains live and caps is writable.
    if unsafe { HidP_GetCaps(parsed.0, &mut caps) } != HIDP_STATUS_SUCCESS
        || caps.UsagePage != FIDO_USAGE_PAGE
        || caps.Usage != FIDO_USAGE
        || caps.InputReportByteLength != FIDO_REPORT_BYTES
        || caps.OutputReportByteLength != FIDO_REPORT_BYTES
    {
        return None;
    }
    let instance = instance_id(path)?;
    let mut product = [0u16; 128];
    // SAFETY: The handle is live and the product buffer is UTF-16 aligned and writable.
    let read = unsafe {
        HidD_GetProductString(
            handle.as_raw_handle(),
            product.as_mut_ptr().cast(),
            size_of_val(&product) as u32,
        )
    };
    let label = read
        .then(|| product.iter().position(|&unit| unit == 0))
        .flatten()
        .and_then(|length| String::from_utf16(&product[..length]).ok())
        .filter(|label| {
            !label.trim().is_empty()
                && label.chars().all(|ch| {
                    !ch.is_control()
                        && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
        })
        .unwrap_or_else(|| "External security key".into());
    Some(ConnectedKey { instance, label })
}

fn instance_id(path: &[u16]) -> Option<String> {
    let mut value = [0u16; MAX_DEVICE_ID_LEN as usize];
    let mut bytes = size_of_val(&value) as u32;
    let mut kind = 0;
    // SAFETY: The interface is terminated and value is writable for the declared size.
    let status = unsafe {
        CM_Get_Device_Interface_PropertyW(
            path.as_ptr(),
            &DEVPKEY_Device_InstanceId,
            &mut kind,
            value.as_mut_ptr().cast(),
            &mut bytes,
            0,
        )
    };
    if status != CR_SUCCESS || kind != DEVPROP_TYPE_STRING || bytes % 2 != 0 {
        return None;
    }
    let units = value.get(..bytes as usize / 2)?.strip_suffix(&[0])?;
    let instance = String::from_utf16(units).ok()?;
    valid_instance_id(&instance).then_some(instance)
}

struct Preparsed(PHIDP_PREPARSED_DATA);

impl Drop for Preparsed {
    fn drop(&mut self) {
        // SAFETY: HidD_GetPreparsedData transferred this allocation.
        unsafe { HidD_FreePreparsedData(self.0) };
    }
}
