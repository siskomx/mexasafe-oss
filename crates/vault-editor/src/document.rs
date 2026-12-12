//! Select a restricted document view using authenticated bytes.

use vault_protocol::VersionId;
use zeroize::Zeroizing;

use crate::text::{Error, Text};

const ROW_BYTES: usize = 16;
const PREFIX: usize = 10;
const ROW_COLUMNS: usize = PREFIX + ROW_BYTES * 3;

pub enum Content {
    Text(Text),
    Binary(Binary),
}

impl Content {
    pub fn open(version: VersionId, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        match Text::open(version, &bytes) {
            Ok(text) => Ok(Self::Text(text)),
            Err(Error::UnsupportedText) => Ok(Self::Binary(Binary { bytes })),
            Err(error) => Err(error),
        }
    }
}

pub struct Binary {
    bytes: Zeroizing<Vec<u8>>,
}

impl Binary {
    pub fn rows(&self) -> usize {
        self.bytes.len().div_ceil(ROW_BYTES)
    }

    pub fn row(&self, index: usize) -> Option<Zeroizing<[u16; ROW_COLUMNS]>> {
        if index >= self.rows() {
            return None;
        }
        let offset = index * ROW_BYTES;
        let bytes = &self.bytes[offset..(offset + ROW_BYTES).min(self.bytes.len())];
        let mut row = Zeroizing::new([u16::from(b' '); ROW_COLUMNS]);
        for (column, digit) in row[..8].iter_mut().enumerate() {
            *digit = hex(((offset >> ((7 - column) * 4)) & 15) as u8);
        }
        for (byte, columns) in bytes.iter().zip(row[PREFIX..].chunks_exact_mut(3)) {
            columns[0] = hex(byte >> 4);
            columns[1] = hex(byte & 15);
        }
        Some(row)
    }
}

fn hex(nibble: u8) -> u16 {
    u16::from(b"0123456789ABCDEF"[usize::from(nibble)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_preview_preserves_bytes_and_formats_only_the_requested_row() {
        let mut data = (0..16).collect::<Vec<u8>>();
        data.extend([0xf0, 0x80, 0xff]);
        let Content::Binary(binary) =
            Content::open(VersionId([1; 16]), Zeroizing::new(data)).unwrap()
        else {
            panic!("expected a binary preview")
        };
        assert_eq!(binary.rows(), 2);
        let first = binary.row(0).unwrap();
        assert_eq!(
            String::from_utf16_lossy(&*first).trim_end(),
            "00000000  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F"
        );
        let last = binary.row(1).unwrap();
        assert_eq!(
            String::from_utf16_lossy(&*last).trim_end(),
            "00000010  F0 80 FF"
        );
        assert!(binary.row(2).is_none());
        assert!(binary.row(usize::MAX).is_none());
    }

    #[test]
    fn view_selection_preserves_text_and_rejects_oversized_input() {
        let version = VersionId([1; 16]);
        assert!(matches!(
            Content::open(version, Zeroizing::new(b"text\r\n".to_vec())),
            Ok(Content::Text(_))
        ));
        assert!(matches!(
            Content::open(version, Zeroizing::new(b"mixed\r\nend\n".to_vec())),
            Ok(Content::Binary(_))
        ));
        assert!(matches!(
            Content::open(
                version,
                Zeroizing::new(vec![
                    0;
                    vault_protocol::document::MAX_OPEN_BYTES as usize + 1
                ])
            ),
            Err(Error::TooLarge)
        ));
    }
}
