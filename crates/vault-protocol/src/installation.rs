//! The single versioned record published for machine-local broker discovery.

pub(crate) mod update;

const MAGIC: &[u8; 8] = b"MXINST\0\x01";
const HEADER: usize = 12;
const MAX_PATH_BYTES: usize = 3 * 32_767;
const MAX_SID_BYTES: usize = 184;
pub(crate) const MAX_RECORD_BYTES: usize = HEADER + MAX_PATH_BYTES + MAX_SID_BYTES;

pub(crate) struct Record<'a> {
    pub(crate) executable: &'a str,
    pub(crate) owner_sid: &'a str,
}

pub(crate) fn decode(bytes: &[u8]) -> Option<Record<'_>> {
    if bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    let (magic, bytes) = bytes.split_first_chunk::<8>()?;
    if magic != MAGIC {
        return None;
    }
    let (path_length, body) = bytes.split_first_chunk::<4>()?;
    let path_length = u32::from_le_bytes(*path_length) as usize;
    if !(1..=MAX_PATH_BYTES).contains(&path_length) {
        return None;
    }
    let (path, sid) = body.split_at_checked(path_length)?;
    if sid.len() > MAX_SID_BYTES
        || !sid.starts_with(b"S-1-")
        || path.contains(&0)
        || sid.contains(&0)
    {
        return None;
    }
    Some(Record {
        executable: std::str::from_utf8(path).ok()?,
        owner_sid: std::str::from_utf8(sid).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_record_binds_a_bounded_utf8_path_and_sid() {
        let path = r"C:\Program Files\Mexasafe\vault-service.exe";
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(path.len() as u32).to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.extend_from_slice(b"S-1-5-18");
        let record = decode(&bytes).unwrap();
        assert_eq!(record.executable, path);
        assert_eq!(record.owner_sid, "S-1-5-18");

        for end in [0, 7, 11, HEADER + path.len(), HEADER + path.len() + 2] {
            assert!(decode(&bytes[..end]).is_none());
        }
        bytes[HEADER] = 0xff;
        assert!(decode(&bytes).is_none());
        bytes[HEADER] = 0;
        assert!(decode(&bytes).is_none());
        bytes[HEADER] = b'C';
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&bytes).is_none());
        bytes[8..12].copy_from_slice(&(path.len() as u32).to_le_bytes());
        bytes[7] = 2;
        assert!(decode(&bytes).is_none());
    }
}
