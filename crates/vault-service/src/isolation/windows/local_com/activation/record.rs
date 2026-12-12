use std::io;

use super::{RECORD_PREFIX, REG_BINARY, REG_DWORD, valid_com_class_id};

pub(super) const SETTINGS: [(&str, u32); 6] = [
    ("AccessPermission", REG_BINARY),
    ("AppIDFlags", REG_DWORD),
    ("AuthenticationLevel", REG_DWORD),
    ("PreferredServerBitness", REG_DWORD),
    ("ROTFlags", REG_DWORD),
    ("SRPTrustLevel", REG_DWORD),
];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) class_id: String,
    pub(super) original_app_id: Option<Vec<u8>>,
}

pub(super) type Settings = [Option<Vec<u8>>; SETTINGS.len()];

pub(super) struct Record {
    pub(super) app_id: String,
    pub(super) bindings: [Option<Binding>; 2],
    pub(super) permission: Vec<u8>,
    pub(super) settings: Settings,
}

impl Record {
    pub(super) fn encode(&self) -> Vec<u8> {
        let extended = self
            .bindings
            .iter()
            .flatten()
            .any(|b| b.original_app_id.is_some());
        let class = |index: usize| {
            self.bindings[index]
                .as_ref()
                .map_or("-", |b| b.class_id.as_str())
        };
        let prefix = if extended { "v2\n" } else { "" };
        let mut bytes = format!("{prefix}{}\n{}\0", class(0), class(1)).into_bytes();
        if extended {
            for binding in &self.bindings {
                append_field(
                    &mut bytes,
                    binding.as_ref().and_then(|b| b.original_app_id.as_deref()),
                );
            }
            for setting in &self.settings {
                append_field(&mut bytes, setting.as_deref());
            }
        }
        bytes.extend_from_slice(&self.permission);
        bytes
    }

    pub(super) fn decode(name: &str, bytes: &[u8]) -> io::Result<Self> {
        let bad = io::ErrorKind::InvalidData;
        let app_id = name
            .strip_prefix(RECORD_PREFIX)
            .filter(|id| valid_com_class_id(id))
            .ok_or(bad)?;
        let (header, payload) =
            bytes.split_at(bytes.iter().position(|&byte| byte == 0).ok_or(bad)?);
        let header = std::str::from_utf8(header).map_err(|_| bad)?;
        let extended = header.starts_with("v2\n");
        let header = header.strip_prefix("v2\n").unwrap_or(header);
        let (class64, class32) = header.split_once('\n').ok_or(bad)?;
        let mut payload = &payload[1..];
        let mut bindings = [None, None];
        for (class, binding) in [class64, class32].into_iter().zip(&mut bindings) {
            let original = if extended {
                take_field(&mut payload)?
            } else {
                None
            };
            if class == "-" && original.is_none() {
                continue;
            }
            if !valid_com_class_id(class)
                || original
                    .as_deref()
                    .is_some_and(|bytes| !valid_binding(bytes))
            {
                return Err(bad.into());
            }
            if extended && original.is_none() {
                return Err(bad.into());
            }
            *binding = Some(Binding {
                class_id: class.to_owned(),
                original_app_id: original,
            });
        }
        let mut settings = Settings::default();
        if extended {
            for ((_, ty), field) in SETTINGS.into_iter().zip(&mut settings) {
                *field = take_field(&mut payload)?;
                if field.as_ref().is_some_and(|data| !valid_setting(ty, data)) {
                    return Err(bad.into());
                }
            }
        }
        if bindings.iter().all(Option::is_none) || payload.len() < 20 {
            return Err(bad.into());
        }
        Ok(Self {
            app_id: app_id.into(),
            bindings,
            permission: payload.to_vec(),
            settings,
        })
    }
}

pub(super) fn valid_setting(ty: u32, data: &[u8]) -> bool {
    match ty {
        REG_BINARY => data.len() >= 20,
        REG_DWORD => data.len() == 4,
        _ => false,
    }
}

fn valid_binding(bytes: &[u8]) -> bool {
    if bytes.len() != 78 || !bytes.ends_with(&[0, 0]) {
        return false;
    }
    let mut guid = [0; 38];
    for (pair, byte) in bytes.chunks_exact(2).zip(&mut guid) {
        if pair[1] != 0 {
            return false;
        }
        *byte = pair[0];
    }
    std::str::from_utf8(&guid).is_ok_and(valid_com_class_id)
}

fn append_field(bytes: &mut Vec<u8>, field: Option<&[u8]>) {
    let field = field.unwrap_or_default();
    bytes.extend((field.len() as u32).to_le_bytes());
    bytes.extend(field);
}

fn take_field(payload: &mut &[u8]) -> io::Result<Option<Vec<u8>>> {
    let bad = io::ErrorKind::InvalidData;
    let (size, rest) = payload.split_at_checked(4).ok_or(bad)?;
    let len = u32::from_le_bytes(size.try_into().map_err(|_| bad)?) as usize;
    let (data, rest) = rest.split_at_checked(len).ok_or(bad)?;
    *payload = rest;
    Ok((len != 0).then(|| data.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolation::windows::local_com::activation::encoded_string;

    #[test]
    fn existing_app_id_recovery_preserves_original_value_bytes() {
        let app_id = "{6b314796-4bc4-496d-85b8-aafb6ed8b3a3}";
        let name = format!("{RECORD_PREFIX}{app_id}");
        let record = Record {
            app_id: app_id.to_owned(),
            bindings: [
                None,
                Some(Binding {
                    class_id: "{975edf8a-00cc-4182-9353-9753ebbe63f1}".to_owned(),
                    original_app_id: Some(encoded_string("{D62C3EB2-0a70-46f9-AF43-6ec7bc0b172b}")),
                }),
            ],
            settings: [
                Some(vec![1; 20]),
                None,
                Some(vec![6, 0, 0, 0]),
                None,
                None,
                None,
            ],
            permission: vec![2; 20],
        };
        let encoded = record.encode();
        let decoded = Record::decode(&name, &encoded).unwrap();
        assert_eq!(decoded.bindings, record.bindings);
        assert_eq!(decoded.settings, record.settings);
        assert_eq!(decoded.permission, record.permission);
        assert_eq!(decoded.encode(), encoded);
        assert!(Record::decode(&name, &encoded[..encoded.len() - 1]).is_err());
        let mut malformed = record;
        malformed.settings[2] = Some(vec![1]);
        assert!(Record::decode(&name, &malformed.encode()).is_err());
    }
}
