//! Bounds for the definite-length CBOR byte and text strings we accept.

pub(super) fn byte(input: &mut &[u8]) -> Option<u8> {
    let (&value, tail) = input.split_first()?;
    *input = tail;
    Some(value)
}

pub(super) fn take<'a>(input: &mut &'a [u8], major: u8, maximum: usize) -> Option<&'a [u8]> {
    let head = byte(input)?;
    if head & 0xe0 != major {
        return None;
    }
    let size = match head & 31 {
        len @ 0..=23 => usize::from(len),
        24 => {
            let len = usize::from(byte(input)?);
            if len < 24 {
                return None;
            }
            len
        }
        25 => {
            let len = usize::from(u16::from_be_bytes([byte(input)?, byte(input)?]));
            if len < 256 {
                return None;
            }
            len
        }
        _ => return None,
    };
    if size > maximum {
        return None;
    }
    let (value, tail) = input.split_at_checked(size)?;
    *input = tail;
    Some(value)
}
