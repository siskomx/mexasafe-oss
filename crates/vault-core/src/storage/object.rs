//! Candidate immutable-object codec. Object keys, names and current-version
//! references belong to the authenticated envelope and manifest layers.

use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305};
use vault_protocol::{ResourceId, VaultId};
use zeroize::{Zeroize, Zeroizing};

pub use crate::crypto::VersionKey;

pub const CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_OBJECT_BYTES: u64 = 1 << 40;
const MAGIC: [u8; 8] = *b"MXOBJ\0\x01\0";
const HEADER_BYTES: usize = 16;
const TAG_BYTES: usize = 16;

pub use vault_protocol::VersionId;

/// Supplied from the service's trusted object reference, never inferred from the
/// object file being opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectIdentity {
    pub vault: VaultId,
    pub object: ResourceId,
    pub version: VersionId,
}

#[derive(Debug)]
pub enum Error {
    InvalidHeader,
    InvalidLength,
    Authentication,
    Entropy(getrandom::Error),
    Io(io::Error),
}

/// Seal one object into a disposable, unpublished output. A failed call can
/// leave a partial ciphertext and must never publish it. This function does
/// not flush storage. The returned key must be wrapped before publication.
pub fn seal(
    identity: ObjectIdentity,
    length: u64,
    mut plaintext: impl Read,
    mut staging: impl Write,
) -> Result<VersionKey, Error> {
    let layout = Layout::new(length)?;
    let key = VersionKey::generate().map_err(Error::Entropy)?;
    let cipher = key.cipher();
    staging.write_all(&layout.header).map_err(Error::Io)?;

    let mut buffer = Zeroizing::new(vec![0; CHUNK_BYTES]);
    for index in 0..layout.chunks {
        let chunk = &mut buffer[..layout.chunk_length(index)];
        read_exact(&mut plaintext, chunk)?;
        seal_chunk(&cipher, &layout, identity, index, chunk, &mut staging)?;
    }
    expect_eof(&mut plaintext)?;
    Ok(key)
}

/// Authenticate an object and write it to a service-controlled staging sink.
/// Each chunk is authenticated before writing, but a later chunk can fail.
/// Expose the staged output only after this returns success and service
/// authorization is rechecked. Never stage plaintext in ordinary files.
pub fn open(
    identity: ObjectIdentity,
    expected_length: u64,
    key: &VersionKey,
    ciphertext: impl Read,
    mut staging: impl Write,
) -> Result<(), Error> {
    let layout = Layout::new(expected_length)?;
    open_chunks(identity, &layout, key, ciphertext, |_, chunk| {
        staging.write_all(chunk).map_err(Error::Io)
    })
}

/// A fully verified copy of the encrypted object. The copy is independent of
/// later store commits and can deliver bounded ranges without caching plaintext.
pub struct Snapshot {
    identity: ObjectIdentity,
    layout: Layout,
    key: VersionKey,
    ciphertext: Box<dyn ReadSnapshot>,
}

trait ReadSnapshot: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSnapshot for T {}

impl Snapshot {
    /// The destination is private staging and may be partially written on error.
    pub fn read_range(&mut self, offset: u64, output: &mut [u8]) -> Result<(), Error> {
        read_range(
            self.identity,
            &self.layout,
            &self.key,
            &mut self.ciphertext,
            offset,
            output,
        )
    }
}

fn read_range(
    identity: ObjectIdentity,
    layout: &Layout,
    key: &VersionKey,
    ciphertext: &mut (impl Read + Seek),
    offset: u64,
    output: &mut [u8],
) -> Result<(), Error> {
    let end = offset
        .checked_add(output.len() as u64)
        .filter(|&end| end <= layout.length)
        .ok_or(Error::InvalidLength)?;
    if output.is_empty() {
        return Ok(());
    }
    let cipher = key.cipher();
    let mut clear = Zeroizing::new(vec![0; CHUNK_BYTES]);
    let first = offset / CHUNK_BYTES as u64;
    ciphertext
        .seek(SeekFrom::Start(sealed_offset(first)))
        .map_err(Error::Io)?;
    let mut cursor = offset;
    for index in first..=(end - 1) / CHUNK_BYTES as u64 {
        let size = layout.chunk_length(index);
        let chunk = &mut clear[..size];
        let mut tag = [0; TAG_BYTES];
        read_exact(ciphertext, chunk)?;
        read_exact(ciphertext, &mut tag)?;
        authenticate_chunk(&cipher, layout, identity, index, chunk, tag)?;
        let local = (cursor % CHUNK_BYTES as u64) as usize;
        let count = (size - local).min((end - cursor) as usize);
        let written = (cursor - offset) as usize;
        output[written..written + count].copy_from_slice(&chunk[local..local + count]);
        cursor += count as u64;
    }
    Ok(())
}

fn sealed_offset(index: u64) -> u64 {
    HEADER_BYTES as u64 + index * (CHUNK_BYTES + TAG_BYTES) as u64
}

/// Incremental authenticated staging with an ephemeral key. It retains only
/// the unfinished chunk in plaintext and requires exclusive, private backing.
pub struct SealedUpload<B> {
    identity: ObjectIdentity,
    layout: Layout,
    key: VersionKey,
    backing: B,
    buffer: Zeroizing<Vec<u8>>,
    received: u64,
    next: u64,
    valid: bool,
}

impl<B: Read + Write + Seek + Send + 'static> SealedUpload<B> {
    pub fn begin(identity: ObjectIdentity, length: u64, mut backing: B) -> Result<Self, Error> {
        let layout = Layout::new(length)?;
        if backing.seek(SeekFrom::End(0)).map_err(Error::Io)? != 0 {
            return Err(Error::InvalidLength);
        }
        let key = VersionKey::generate().map_err(Error::Entropy)?;
        backing.write_all(&layout.header).map_err(Error::Io)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(length.min(CHUNK_BYTES as u64) as usize)
            .map_err(|_| Error::Io(io::ErrorKind::OutOfMemory.into()))?;
        Ok(Self {
            identity,
            layout,
            key,
            backing,
            buffer: Zeroizing::new(buffer),
            received: 0,
            next: 0,
            valid: true,
        })
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    pub fn append(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        if !self.valid || bytes.len() as u64 > self.layout.length - self.received {
            return Err(Error::InvalidLength);
        }
        while !bytes.is_empty() {
            let size = self.layout.chunk_length(self.next);
            let count = bytes.len().min(size - self.buffer.len());
            self.buffer.extend_from_slice(&bytes[..count]);
            self.received += count as u64;
            bytes = &bytes[count..];
            if self.buffer.len() == size {
                self.seal_buffer()?;
            }
        }
        Ok(())
    }

    /// Verify an idempotent resend, which may cross a sealed chunk boundary.
    pub fn matches(&mut self, offset: u64, bytes: &[u8]) -> Result<bool, Error> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(Error::InvalidLength)?;
        if !self.valid || bytes.len() > CHUNK_BYTES || end > self.received {
            return Err(Error::InvalidLength);
        }
        let sealed = (self.next * CHUNK_BYTES as u64).min(self.layout.length);
        let count = (end.min(sealed).saturating_sub(offset)) as usize;
        let (earlier, pending) = bytes.split_at(count);
        if !earlier.is_empty() {
            let mut clear = Zeroizing::new(vec![0; count]);
            read_range(
                self.identity,
                &self.layout,
                &self.key,
                &mut self.backing,
                offset,
                &mut clear,
            )?;
            if earlier != clear.as_slice() {
                return Ok(false);
            }
        }
        let start = (offset + count as u64).saturating_sub(sealed) as usize;
        Ok(self.buffer.get(start..start + pending.len()) == Some(pending))
    }

    pub fn finish(mut self) -> Result<impl Read, Error> {
        if !self.valid || self.received != self.layout.length {
            return Err(Error::InvalidLength);
        }
        if self.layout.length == 0 {
            self.seal_buffer()?;
        }
        self.backing.flush().map_err(Error::Io)?;
        Ok(UploadReader {
            snapshot: Snapshot {
                identity: self.identity,
                layout: self.layout,
                key: self.key,
                ciphertext: Box::new(self.backing),
            },
            offset: 0,
        })
    }

    fn seal_buffer(&mut self) -> Result<(), Error> {
        // Even a partial backing failure retires this key and nonce sequence.
        self.valid = false;
        self.backing
            .seek(SeekFrom::Start(sealed_offset(self.next)))
            .map_err(Error::Io)?;
        seal_chunk(
            &self.key.cipher(),
            &self.layout,
            self.identity,
            self.next,
            &mut self.buffer,
            &mut self.backing,
        )?;
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
        self.next += 1;
        self.valid = true;
        Ok(())
    }
}

struct UploadReader {
    snapshot: Snapshot,
    offset: u64,
}

impl Read for UploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = (self.snapshot.layout.length - self.offset).min(output.len() as u64) as usize;
        self.snapshot
            .read_range(self.offset, &mut output[..count])
            .map_err(|error| match error {
                Error::Io(error) => error,
                _ => io::ErrorKind::InvalidData.into(),
            })?;
        self.offset += count as u64;
        Ok(count)
    }
}

pub(super) fn snapshot(
    identity: ObjectIdentity,
    length: u64,
    key: VersionKey,
    source: impl Read,
    limit: usize,
    check: impl FnMut() -> io::Result<()>,
) -> Result<Snapshot, Error> {
    if length > limit as u64 {
        return Err(Error::InvalidLength);
    }
    let capacity = usize::try_from(sealed_length(length)?).map_err(|_| Error::InvalidLength)?;
    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Io(io::ErrorKind::OutOfMemory.into()))?;
    snapshot_to(
        identity,
        length,
        key,
        source,
        Cursor::new(ciphertext),
        limit,
        check,
    )
}

pub(super) fn snapshot_to(
    identity: ObjectIdentity,
    length: u64,
    key: VersionKey,
    mut source: impl Read,
    mut ciphertext: impl Read + Write + Seek + Send + 'static,
    limit: usize,
    mut check: impl FnMut() -> io::Result<()>,
) -> Result<Snapshot, Error> {
    let layout = Layout::new(length)?;
    if length > limit as u64 || ciphertext.seek(SeekFrom::End(0)).map_err(Error::Io)? != 0 {
        return Err(Error::InvalidLength);
    }
    let mut remaining = layout.sealed_length();
    let copy = |bytes: &mut [u8]| -> io::Result<usize> {
        let read = source.read(bytes)?;
        if read > bytes.len() || read as u64 > remaining {
            return Err(io::ErrorKind::InvalidData.into());
        }
        ciphertext.write_all(&bytes[..read])?;
        remaining -= read as u64;
        Ok(read)
    };
    open_chunks(identity, &layout, &key, CiphertextReader(copy), |_, _| {
        check().map_err(Error::Io)
    })?;
    ciphertext.flush().map_err(Error::Io)?;
    check().map_err(Error::Io)?;
    Ok(Snapshot {
        identity,
        layout,
        key,
        ciphertext: Box::new(ciphertext),
    })
}

struct CiphertextReader<F>(F);

impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for CiphertextReader<F> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        (self.0)(bytes)
    }
}

/// Authenticate and reseal one immutable object in bounded memory.
pub(super) fn reseal(
    source: ObjectIdentity,
    destination: ObjectIdentity,
    length: u64,
    source_key: &VersionKey,
    ciphertext: impl Read,
    mut staging: impl Write,
    mut check: impl FnMut() -> io::Result<()>,
) -> Result<VersionKey, Error> {
    let layout = Layout::new(length)?;
    let key = VersionKey::generate().map_err(Error::Entropy)?;
    let cipher = key.cipher();
    staging.write_all(&layout.header).map_err(Error::Io)?;
    open_chunks(source, &layout, source_key, ciphertext, |index, chunk| {
        check().map_err(Error::Io)?;
        seal_chunk(&cipher, &layout, destination, index, chunk, &mut staging)
    })?;
    check().map_err(Error::Io)?;
    Ok(key)
}

fn seal_chunk(
    cipher: &ChaCha20Poly1305,
    layout: &Layout,
    identity: ObjectIdentity,
    index: u64,
    chunk: &mut [u8],
    staging: &mut impl Write,
) -> Result<(), Error> {
    let tag = cipher
        .encrypt_inout_detached(
            &nonce(index).into(),
            &layout.aad(identity, index),
            (&mut *chunk).into(),
        )
        .map_err(|_| Error::Authentication)?;
    staging.write_all(chunk).map_err(Error::Io)?;
    staging.write_all(&tag).map_err(Error::Io)
}

fn open_chunks(
    identity: ObjectIdentity,
    layout: &Layout,
    key: &VersionKey,
    mut ciphertext: impl Read,
    mut dispatch: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut header = [0; HEADER_BYTES];
    read_exact(&mut ciphertext, &mut header)?;
    if header != layout.header {
        return Err(Error::InvalidHeader);
    }

    let cipher = key.cipher();
    let mut buffer = Zeroizing::new(vec![0; CHUNK_BYTES]);
    let mut tag = [0; TAG_BYTES];
    for index in 0..layout.chunks {
        let chunk = &mut buffer[..layout.chunk_length(index)];
        read_exact(&mut ciphertext, chunk)?;
        read_exact(&mut ciphertext, &mut tag)?;
        authenticate_chunk(&cipher, layout, identity, index, chunk, tag)?;
        dispatch(index, chunk)?;
    }
    expect_eof(&mut ciphertext)
}

fn authenticate_chunk(
    cipher: &ChaCha20Poly1305,
    layout: &Layout,
    identity: ObjectIdentity,
    index: u64,
    chunk: &mut [u8],
    tag: [u8; TAG_BYTES],
) -> Result<(), Error> {
    cipher
        .decrypt_inout_detached(
            &nonce(index).into(),
            &layout.aad(identity, index),
            chunk.into(),
            &tag.into(),
        )
        .map_err(|_| Error::Authentication)
}

/// Exact logical ciphertext charge, including the empty-object record.
pub fn sealed_length(length: u64) -> Result<u64, Error> {
    Ok(Layout::new(length)?.sealed_length())
}

struct Layout {
    length: u64,
    chunks: u64,
    header: [u8; HEADER_BYTES],
}

impl Layout {
    fn new(length: u64) -> Result<Self, Error> {
        if length > MAX_OBJECT_BYTES {
            return Err(Error::InvalidLength);
        }
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(&MAGIC);
        header[8..].copy_from_slice(&length.to_le_bytes());
        let chunks = length.div_ceil(CHUNK_BYTES as u64).max(1);
        Ok(Self {
            length,
            chunks,
            header,
        })
    }

    fn chunk_length(&self, index: u64) -> usize {
        (self.length - index * CHUNK_BYTES as u64).min(CHUNK_BYTES as u64) as usize
    }

    fn sealed_length(&self) -> u64 {
        HEADER_BYTES as u64 + self.length + self.chunks * TAG_BYTES as u64
    }

    fn aad(&self, identity: ObjectIdentity, index: u64) -> [u8; 72] {
        let mut aad = [0; 72];
        aad[..16].copy_from_slice(&self.header);
        aad[16..32].copy_from_slice(&identity.vault.0);
        aad[32..48].copy_from_slice(&identity.object.0);
        aad[48..64].copy_from_slice(&identity.version.0);
        aad[64..].copy_from_slice(&index.to_le_bytes());
        aad
    }
}

/// Index values repeat across objects. The sealer generates an independent
/// 256-bit key on every call and never takes a caller-supplied encryption key.
fn nonce(index: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&index.to_le_bytes());
    nonce
}

fn read_exact(input: &mut impl Read, destination: &mut [u8]) -> Result<(), Error> {
    input.read_exact(destination).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::InvalidLength
        } else {
            Error::Io(error)
        }
    })
}

fn expect_eof(input: &mut impl Read) -> Result<(), Error> {
    let mut byte = Zeroizing::new([0]);
    match read_exact(input, byte.as_mut()) {
        Ok(()) => Err(Error::InvalidLength),
        Err(Error::InvalidLength) => Ok(()),
        Err(error) => Err(error),
    }
}
