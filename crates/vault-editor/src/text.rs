//! Bounded UTF-8 editor model. Uniform LF or CRLF style is preserved on save.

use vault_protocol::{VersionId, document::MAX_OPEN_BYTES};
use zeroize::Zeroizing;

const MAX_TEXT_BYTES: usize = MAX_OPEN_BYTES as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedText,
    TooLarge,
}

pub struct Text {
    text: Zeroizing<String>,
    bytes_on_save: usize,
    crlf: bool,
    cursor: usize,
    version: VersionId,
    dirty: bool,
}

impl Text {
    pub fn open(version: VersionId, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_TEXT_BYTES {
            return Err(Error::TooLarge);
        }
        let source = std::str::from_utf8(bytes).map_err(|_| Error::UnsupportedText)?;
        let mut content = Zeroizing::new(String::with_capacity(MAX_TEXT_BYTES));
        let mut chars = source.chars();
        let mut seen_lf = false;
        let mut seen_crlf = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\r' if chars.next() == Some('\n') => {
                    seen_crlf = true;
                    content.push('\n');
                }
                '\n' => {
                    seen_lf = true;
                    content.push('\n');
                }
                '\t' => content.push(ch),
                ch if !ch.is_control() => content.push(ch),
                _ => return Err(Error::UnsupportedText),
            }
        }
        if seen_lf && seen_crlf {
            return Err(Error::UnsupportedText);
        }
        Ok(Self {
            text: content,
            bytes_on_save: bytes.len(),
            crlf: seen_crlf,
            cursor: 0,
            version,
            dirty: false,
        })
    }

    pub fn content(&self) -> &str {
        &self.text
    }
    pub fn version(&self) -> VersionId {
        self.version
    }
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    pub fn saved(&mut self, version: VersionId) {
        self.version = version;
        self.dirty = false;
    }

    pub fn insert(&mut self, ch: char) -> Result<(), Error> {
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            return Err(Error::UnsupportedText);
        }
        let length = self.encoded_size(ch);
        if self.bytes_on_save + length > MAX_TEXT_BYTES {
            return Err(Error::TooLarge);
        }
        self.text.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
        self.bytes_on_save += length;
        self.dirty = true;
        Ok(())
    }

    pub fn left(&mut self) {
        if let Some((i, _)) = self.text[..self.cursor].char_indices().next_back() {
            self.cursor = i;
        }
    }
    pub fn right(&mut self) {
        if let Some(ch) = self.text[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }
    pub fn backspace(&mut self) {
        if self.cursor > 0 {
            self.left();
            self.delete();
        }
    }
    pub fn delete(&mut self) {
        if self.cursor < self.text.len() {
            let ch = self.text.remove(self.cursor);
            self.bytes_on_save -= self.encoded_size(ch);
            self.dirty = true;
        }
    }
    pub fn home(&mut self) {
        self.cursor = self.text[..self.cursor].rfind('\n').map_or(0, |n| n + 1);
    }
    pub fn end(&mut self) {
        self.cursor += self.text[self.cursor..]
            .find('\n')
            .unwrap_or(self.text.len() - self.cursor);
    }
    pub fn vertical(&mut self, down: bool) {
        let (row, column) = self.position();
        let sought = if down {
            row + 1
        } else if let Some(up) = row.checked_sub(1) {
            up
        } else {
            return;
        };
        let mut offset = 0;
        for (index, line) in self.text.split('\n').enumerate() {
            if index == sought {
                self.cursor = offset
                    + line
                        .char_indices()
                        .nth(column)
                        .map_or(line.len(), |(index, _)| index);
                return;
            }
            offset += line.len() + 1;
        }
    }

    pub fn position(&self) -> (usize, usize) {
        let left = &self.text[..self.cursor];
        (
            left.bytes().filter(|&ch| ch == b'\n').count(),
            left.rsplit('\n').next().unwrap_or_default().chars().count(),
        )
    }

    pub fn encoded(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.bytes_on_save));
        for (index, segment) in self.text.split('\n').enumerate() {
            if index > 0 {
                out.extend_from_slice(if self.crlf { b"\r\n" } else { b"\n" });
            }
            out.extend_from_slice(segment.as_bytes());
        }
        out
    }

    fn encoded_size(&self, ch: char) -> usize {
        if ch == '\n' && self.crlf {
            2
        } else {
            ch.len_utf8()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_preserves_crlf_and_the_returned_save_version() {
        let mut text = Text::open(VersionId([1; 16]), "é🙂\r\nnext".as_bytes()).unwrap();
        text.right();
        text.delete();
        text.end();
        text.insert('!').unwrap();
        text.vertical(true);
        text.home();
        text.insert('λ').unwrap();
        assert_eq!(text.encoded().as_slice(), "é!\r\nλnext".as_bytes());
        assert!(text.dirty());
        text.saved(VersionId([2; 16]));
        assert_eq!(text.version(), VersionId([2; 16]));
        assert!(!text.dirty());
    }

    #[test]
    fn unsupported_or_oversized_text_does_not_enter_the_editor() {
        for input in [b"mixed\nending\r\n".as_slice(), b"bad\x00", &[0xff]] {
            assert!(matches!(
                Text::open(VersionId([1; 16]), input),
                Err(Error::UnsupportedText)
            ));
        }
        let bytes = vec![b'a'; MAX_TEXT_BYTES];
        let mut text = Text::open(VersionId([1; 16]), &bytes).unwrap();
        assert_eq!(text.insert('é'), Err(Error::TooLarge));
        assert_eq!(text.encoded().as_slice(), bytes);
    }
}
