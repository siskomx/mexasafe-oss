//! Private replace-on-save workspace for stream-based application adapters.

use std::{
    io::{self, Read},
    sync::Arc,
};

use zeroize::Zeroizing;

use crate::{SessionId, VersionId, broker::export::valid_windows_file_name};

#[cfg(test)]
use super::MAX_NAMED_WORKSPACE_STREAM_BYTES;
use super::edit_buffer::EditBudget;
use super::{MAX_SAVE_UPLOAD_BYTES, edit_buffer::EditBuffer};

const TEMPORARY_LIMIT: usize = 8;
const COLLECTION_TEMPORARY_LIMIT: usize = 16;

/// Identity of one stream inside its originating workspace.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StreamId(u32);

impl StreamId {
    pub fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
}

#[derive(Clone, Copy)]
pub struct StreamInfo<'a> {
    pub id: StreamId,
    pub name: &'a str,
    pub length: u64,
    pub capacity: u64,
}

struct StreamName {
    name: Zeroizing<String>,
    key: Zeroizing<String>,
}

struct Stream {
    id: StreamId,
    buffer: EditBuffer,
}

/// One document's replacement and its bounded temporary streams. Names
/// stay inside the adapter and identify streams, never filesystem paths.
pub struct EditWorkspace {
    session: SessionId,
    base: VersionId,
    primary: StreamName,
    output: Option<Stream>,
    temporary: Vec<(StreamName, Stream)>,
    displaced: Vec<(StreamName, Stream)>,
    collection_paths: bool,
    next_stream_id: u32,
    budget: u64,
    dynamic_budget: Option<Arc<EditBudget>>,
    create_buffer: Box<dyn Fn(u64) -> io::Result<EditBuffer> + Send + Sync>,
}

/// An exact temporary held in place until its replacement is accepted.
pub struct PrimaryReplacement<'a> {
    workspace: &'a mut EditWorkspace,
    index: usize,
    retained_name: Option<StreamName>,
}

impl PrimaryReplacement<'_> {
    pub fn buffer(&self) -> &EditBuffer {
        &self.workspace.temporary[self.index].1.buffer
    }

    pub fn workspace(&self) -> &EditWorkspace {
        self.workspace
    }

    pub fn retain_target(mut self, expected: StreamId) -> io::Result<Self> {
        if self.workspace.primary_stream_id() != Some(expected) {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.workspace
            .displaced
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.retained_name = Some(stream_name(
            &self.workspace.primary.name,
            self.workspace.collection_paths,
        )?);
        Ok(self)
    }

    pub fn promote(self) {
        if let Some(name) = self.retained_name {
            // The replacement owns the workspace exclusively after checking the target.
            let previous = self
                .workspace
                .output
                .take()
                .expect("verified primary target");
            self.workspace.displaced.push((name, previous));
        }
        self.workspace.promote_temporary(self.index);
    }
}

impl EditWorkspace {
    /// ADR 0776: reserve the primary and the existing bounded set of temporary
    /// streams when a local application puts its entire TEMP here.
    pub fn startup_temporary_budget(capacity: u64) -> u64 {
        Self::temporary_budget(capacity, TEMPORARY_LIMIT)
    }

    /// Reserve one primary and the bounded collection working streams.
    pub fn collection_temporary_budget(capacity: u64) -> u64 {
        Self::temporary_budget(capacity, COLLECTION_TEMPORARY_LIMIT)
    }

    fn temporary_budget(capacity: u64, temporary_limit: usize) -> u64 {
        capacity.saturating_mul(temporary_limit as u64 + 1)
    }

    pub fn new(
        session: SessionId,
        base: VersionId,
        primary: &str,
        budget: u64,
    ) -> io::Result<Self> {
        if budget > u64::from(MAX_SAVE_UPLOAD_BYTES) * 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::with_buffers(session, base, primary, budget, EditBuffer::new)
    }

    pub fn with_buffers(
        session: SessionId,
        base: VersionId,
        primary: &str,
        budget: u64,
        create_buffer: impl Fn(u64) -> io::Result<EditBuffer> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if session.0 == [0; 16] || base.0 == [0; 16] || budget == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            session,
            base,
            primary: stream_name(primary, false)?,
            output: None,
            temporary: Vec::new(),
            displaced: Vec::new(),
            collection_paths: false,
            next_stream_id: 0,
            budget,
            dynamic_budget: None,
            create_buffer: Box::new(create_buffer),
        })
    }

    pub fn with_collection_paths(mut self) -> io::Result<Self> {
        self.collection_paths = true;
        self.with_dynamic_budget()
    }

    /// Charge actual backing growth without enabling collection path names.
    pub fn with_dynamic_budget(mut self) -> io::Result<Self> {
        if self.dynamic_budget.is_none() {
            let budget = EditBudget::new(self.budget);
            for stream in self
                .output
                .iter_mut()
                .chain(self.temporary.iter_mut().map(|(_, stream)| stream))
                .chain(self.displaced.iter_mut().map(|(_, stream)| stream))
            {
                stream.buffer.attach_budget(&budget)?;
            }
            self.dynamic_budget = Some(budget);
        }
        Ok(self)
    }

    fn temporary_limit(&self) -> usize {
        if self.collection_paths {
            COLLECTION_TEMPORARY_LIMIT
        } else {
            TEMPORARY_LIMIT
        }
    }

    pub fn binding(&self) -> (SessionId, VersionId) {
        (self.session, self.base)
    }

    pub fn install_initialized_primary(&mut self, mut buffer: EditBuffer) -> io::Result<()> {
        if self.output.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.reserve(buffer.capacity_limit())?;
        if let Some(budget) = &self.dynamic_budget {
            buffer.attach_budget(budget)?;
        }
        self.output = Some(self.new_stream(buffer)?);
        Ok(())
    }

    /// Initialize the primary working copy from a complete bounded source.
    /// A partial input is discarded and consumes no workspace capacity.
    pub fn stage_primary(
        &mut self,
        length: u64,
        capacity: u64,
        source: impl Read,
    ) -> io::Result<()> {
        if self.output.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.reserve(capacity)?;
        let mut buffer = self.empty_buffer(capacity)?;
        buffer.load_from_reader(length, source)?;
        self.output = Some(self.new_stream(buffer)?);
        Ok(())
    }

    /// Edit the current primary stream at its own cursor.
    pub fn primary_mut(&mut self) -> io::Result<&mut EditBuffer> {
        self.output
            .as_mut()
            .map(|stream| &mut stream.buffer)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// Transfer the primary to another in-process adapter interface.
    /// Any remaining temporary streams are dropped with the workspace.
    pub fn into_primary(self) -> io::Result<EditBuffer> {
        self.output
            .map(|stream| stream.buffer)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// Reserve a named stream. Collections charge bounded growth; other
    /// workspaces charge full capacity. Retain backings until commit/discard.
    pub fn create_temporary(&mut self, name: &str, capacity: u64) -> io::Result<&mut EditBuffer> {
        let index = self.insert_temporary(name, capacity)?;
        Ok(&mut self.temporary[index].1.buffer)
    }

    /// Create a stream for a provider open without exposing its buffer.
    pub fn create_temporary_stream(&mut self, name: &str, capacity: u64) -> io::Result<StreamId> {
        let index = self.insert_temporary(name, capacity)?;
        Ok(self.temporary[index].1.id)
    }

    fn insert_temporary(&mut self, name: &str, capacity: u64) -> io::Result<usize> {
        let name = stream_name(name, self.collection_paths)?;
        if self.primary.key == name.key || self.find_temporary(&name).is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if self.temporary.len() + self.displaced.len() >= self.temporary_limit() {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "workspace temporary stream limit reached",
            ));
        }
        self.reserve(capacity)?;
        let entry = self.temporary.len();
        let buffer = self.empty_buffer(capacity)?;
        let stream = self.new_stream(buffer)?;
        self.temporary.push((name, stream));
        Ok(entry)
    }

    pub fn temporary_mut(&mut self, name: &str) -> io::Result<&mut EditBuffer> {
        let index = self.temporary_index(name)?;
        Ok(&mut self.temporary[index].1.buffer)
    }

    /// Resolve one local leaf to a stream identity within this workspace.
    pub fn stream_id(&self, name: &str) -> io::Result<StreamId> {
        let name = stream_name(name, self.collection_paths)?;
        if name.key == self.primary.key {
            return self
                .primary_stream_id()
                .ok_or_else(|| io::ErrorKind::NotFound.into());
        }
        let index = self.find_temporary(&name).ok_or(io::ErrorKind::NotFound)?;
        Ok(self.temporary[index].1.id)
    }

    pub fn primary_stream_id(&self) -> Option<StreamId> {
        self.output.as_ref().map(|stream| stream.id)
    }

    pub fn is_primary_name(&self, name: &str) -> io::Result<bool> {
        Ok(stream_name(name, self.collection_paths)?.key == self.primary.key)
    }

    pub fn prepare_primary_replacement(
        &mut self,
        id: StreamId,
    ) -> io::Result<PrimaryReplacement<'_>> {
        let index = self.temporary_stream_index(id)?;
        Ok(PrimaryReplacement {
            workspace: self,
            index,
            retained_name: None,
        })
    }

    /// Move the working copy to a private backup name during replacement.
    /// The committed document is unaffected.
    pub fn stage_primary_backup(
        &mut self,
        destination: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        let name = stream_name(destination, self.collection_paths)?;
        if name.key == self.primary.key {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let existing = self.find_temporary(&name);
        if let Some(index) = existing {
            if !replace_existing || !self.temporary[index].1.buffer.is_empty() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        } else if self.temporary.len() + self.displaced.len() >= self.temporary_limit() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let primary = self.output.take().ok_or(io::ErrorKind::NotFound)?;
        if let Some(index) = existing {
            self.temporary[index].1 = primary;
        } else {
            self.temporary.push((name, primary));
        }
        Ok(())
    }

    pub fn streams(&self) -> impl Iterator<Item = StreamInfo<'_>> {
        self.buffers().map(|(info, _)| info)
    }

    /// Borrow private working buffers without moving their open-file cursors.
    pub fn buffers(&self) -> impl Iterator<Item = (StreamInfo<'_>, &EditBuffer)> {
        let primary = self
            .output
            .iter()
            .map(|stream| (stream.info(&self.primary), &stream.buffer));
        let temporary = self
            .temporary
            .iter()
            .map(|(name, stream)| (stream.info(name), &stream.buffer));
        primary.chain(temporary)
    }

    /// Describe the initial primary before allocating its working buffer.
    pub fn initial_primary_info(&self, length: u64, capacity: u64) -> io::Result<StreamInfo<'_>> {
        if self.next_stream_id != 0 || length > capacity {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.reserve(capacity)?;
        Ok(StreamInfo {
            id: StreamId(1),
            name: &self.primary.name,
            length,
            capacity,
        })
    }

    pub fn stream_info(&self, id: StreamId) -> io::Result<StreamInfo<'_>> {
        self.streams()
            .find(|stream| stream.id == id)
            .or_else(|| {
                self.displaced
                    .iter()
                    .find_map(|(name, stream)| (stream.id == id).then(|| stream.info(name)))
            })
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// Resolve a working stream or one retained for its existing handles.
    /// Reusing the name never changes the meaning of a stream identity.
    pub fn stream_mut(&mut self, id: StreamId) -> io::Result<&mut EditBuffer> {
        self.output
            .iter_mut()
            .chain(self.temporary.iter_mut().map(|(_, stream)| stream))
            .chain(self.displaced.iter_mut().map(|(_, stream)| stream))
            .find(|stream| stream.id == id)
            .map(|stream| &mut stream.buffer)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    pub fn discard_temporary(&mut self, name: &str) -> io::Result<()> {
        let index = self.temporary_index(name)?;
        drop(self.temporary.swap_remove(index));
        Ok(())
    }

    /// Discard the exact temporary stream associated with a provider handle.
    pub fn discard_stream(&mut self, id: StreamId) -> io::Result<()> {
        let index = self.temporary_stream_index(id)?;
        drop(self.temporary.swap_remove(index));
        Ok(())
    }

    /// Rename a temporary within this workspace. Replacing another
    /// temporary releases its capacity. Replacing the primary stages the
    /// candidate for the usual version-bound save.
    pub fn rename_temporary(
        &mut self,
        source: &str,
        destination: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        let source = self.temporary_index(source)?;
        self.rename_at(source, destination, replace_existing, None)
    }

    /// Rename an exact open temporary stream without resolving its old name.
    pub fn rename_stream(
        &mut self,
        id: StreamId,
        destination: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        let source = self.temporary_stream_index(id)?;
        self.rename_at(source, destination, replace_existing, None)
    }

    /// Replace the exact named temporary target while retaining its stream
    /// for already opened handles. The displaced data stay private and
    /// consume their existing reservation until the broker releases them.
    pub fn replace_stream_retaining_target(
        &mut self,
        source: StreamId,
        destination: &str,
        expected_target: StreamId,
    ) -> io::Result<()> {
        let source = self.temporary_stream_index(source)?;
        self.rename_at(source, destination, true, Some(expected_target))
    }

    pub fn is_displaced(&self, id: StreamId) -> bool {
        self.displaced.iter().any(|(_, stream)| stream.id == id)
    }

    /// Reserve all possible detached entries before accepting an asynchronous
    /// unlink. Cleanup can then detach its stream without needing to allocate.
    pub fn prepare_stream_unlink(&mut self, id: StreamId) -> io::Result<()> {
        self.temporary_stream_index(id)?;
        self.displaced
            .try_reserve(self.temporary_limit() - self.displaced.len())
            .map_err(|_| io::ErrorKind::OutOfMemory.into())
    }

    /// Remove a temporary's name while preserving access by its existing ID.
    pub fn unlink_stream(&mut self, id: StreamId) -> io::Result<()> {
        let index = self.temporary_stream_index(id)?;
        self.displaced
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.displaced.push(self.temporary.swap_remove(index));
        Ok(())
    }

    /// Release a displaced stream after the final handle closes.
    pub fn release_displaced_stream(&mut self, id: StreamId) -> bool {
        let Some(index) = self
            .displaced
            .iter()
            .position(|(_, stream)| stream.id == id)
        else {
            return false;
        };
        self.displaced.swap_remove(index);
        true
    }

    fn rename_at(
        &mut self,
        source: usize,
        destination: &str,
        replace_existing: bool,
        retain_target: Option<StreamId>,
    ) -> io::Result<()> {
        let destination = stream_name(destination, self.collection_paths)?;
        let existing = self.find_temporary(&destination);
        if let Some(expected) = retain_target {
            if existing
                .is_none_or(|index| index == source || self.temporary[index].1.id != expected)
            {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.displaced
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
        }
        if self.primary.key == destination.key {
            if !replace_existing {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            self.promote_temporary(source);
            return Ok(());
        }
        match existing {
            Some(existing) if existing == source => {
                self.temporary[source].0 = destination;
                Ok(())
            }
            Some(_) if !replace_existing => Err(io::ErrorKind::AlreadyExists.into()),
            Some(existing) => {
                let (_, candidate) = self.temporary.remove(source);
                // Removing the source shifts later entries by one.
                let index = existing - usize::from(existing > source);
                let previous =
                    std::mem::replace(&mut self.temporary[index], (destination, candidate));
                if retain_target.is_some() {
                    self.displaced.push(previous);
                }
                Ok(())
            }
            None => {
                self.temporary[source].0 = destination;
                Ok(())
            }
        }
    }

    /// Promote an existing temporary stream. A missing source leaves the
    /// current replacement available. The broker owns publication.
    pub fn replace_primary(&mut self, name: &str) -> io::Result<()> {
        let index = self.temporary_index(name)?;
        self.promote_temporary(index);
        Ok(())
    }

    fn promote_temporary(&mut self, index: usize) {
        let (_, candidate) = self.temporary.swap_remove(index);
        self.output = Some(candidate);
    }

    fn temporary_index(&self, name: &str) -> io::Result<usize> {
        let name = stream_name(name, self.collection_paths)?;
        self.find_temporary(&name)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn temporary_stream_index(&self, id: StreamId) -> io::Result<usize> {
        self.temporary
            .iter()
            .position(|(_, stream)| stream.id == id)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn find_temporary(&self, name: &StreamName) -> Option<usize> {
        self.temporary
            .iter()
            .position(|(leaf, _)| leaf.key == name.key)
    }

    fn empty_buffer(&self, capacity: u64) -> io::Result<EditBuffer> {
        let mut buffer = (self.create_buffer)(capacity)?;
        if buffer.capacity_limit() != capacity || !buffer.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Some(budget) = &self.dynamic_budget {
            buffer.attach_budget(budget)?;
        }
        Ok(buffer)
    }

    fn new_stream(&mut self, buffer: EditBuffer) -> io::Result<Stream> {
        self.next_stream_id = self
            .next_stream_id
            .checked_add(1)
            .ok_or(io::ErrorKind::StorageFull)?;
        Ok(Stream {
            id: StreamId(self.next_stream_id),
            buffer,
        })
    }

    fn reserve(&self, capacity: u64) -> io::Result<()> {
        if self.dynamic_budget.is_some() {
            return if capacity > 0 {
                Ok(())
            } else {
                Err(io::ErrorKind::StorageFull.into())
            };
        }
        let reserved: u64 = self
            .temporary
            .iter()
            .chain(&self.displaced)
            .map(|(_, stream)| stream.buffer.capacity_limit())
            .sum();
        let reserved = reserved
            + self
                .output
                .as_ref()
                .map_or(0, |stream| stream.buffer.capacity_limit());
        if capacity == 0 || capacity > self.budget.saturating_sub(reserved) {
            // ADR 0776: distinguish workspace reservations from physical disk exhaustion.
            Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "workspace capacity exceeded: requested={capacity}, reserved={reserved}, budget={}",
                    self.budget
                ),
            ))
        } else {
            Ok(())
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn replacement(&self) -> Option<&EditBuffer> {
        self.output.as_ref().map(|stream| &stream.buffer)
    }

    /// Update the base after the broker's final commit succeeds.
    pub fn committed(&mut self, version: VersionId, retain_primary: bool) {
        self.base = version;
        if !retain_primary {
            self.output = None;
        }
    }
}

impl Stream {
    fn info<'a>(&self, name: &'a StreamName) -> StreamInfo<'a> {
        StreamInfo {
            id: self.id,
            name: &name.name,
            length: self.buffer.len(),
            capacity: self.buffer.capacity_limit(),
        }
    }
}

fn stream_name(name: &str, collection_paths: bool) -> io::Result<StreamName> {
    let valid = if collection_paths {
        name.split('\\').enumerate().all(|(index, component)| {
            index < super::MAX_LOCATION_COMPONENTS && valid_windows_file_name(component)
        })
    } else {
        valid_windows_file_name(name)
    };
    if !valid {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(StreamName {
        name: Zeroizing::new(name.to_owned()),
        key: workspace_stream_key(name),
    })
}

/// Match collection parents using the directory comparison, preserving the leaf comparison.
pub fn workspace_stream_key(path: &str) -> Zeroizing<String> {
    let Some((parent, leaf)) = path.rsplit_once('\\') else {
        return Zeroizing::new(path.to_lowercase());
    };
    let mut key = Zeroizing::new(parent.to_uppercase());
    let leaf = Zeroizing::new(leaf.to_lowercase());
    key.push('\\');
    key.push_str(&leaf);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn temporary_renames_respect_overwrite_and_keep_the_commit_base() {
        let session = SessionId([1; 16]);
        let base = VersionId([2; 16]);
        let mut workspace = EditWorkspace::new(session, base, "Extensionless", 9).unwrap();
        workspace.stage_primary(3, 3, &b"old"[..]).unwrap();
        workspace
            .create_temporary("draft", 3)
            .unwrap()
            .write_all(b"new")
            .unwrap();
        workspace.create_temporary("target", 3).unwrap();
        assert_eq!(
            workspace
                .rename_temporary("draft", "TARGET", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(
            workspace
                .rename_temporary("draft", "../escape", true)
                .is_err()
        );
        workspace.rename_temporary("draft", "TARGET", true).unwrap();
        assert!(workspace.temporary_mut("draft").is_err());
        workspace.create_temporary("spare", 3).unwrap();
        assert_eq!(
            workspace
                .rename_temporary("target", "EXTENSIONLESS", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut bytes = [0; 3];
        workspace
            .primary_mut()
            .unwrap()
            .reader()
            .read_exact(&mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"old");
        workspace
            .rename_temporary("target", "EXTENSIONLESS", true)
            .unwrap();
        workspace
            .primary_mut()
            .unwrap()
            .reader()
            .read_exact(&mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"new");
        assert_eq!(workspace.binding(), (session, base));
    }

    #[test]
    fn prepared_replacement_keeps_both_names_until_promoted() {
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Extensionless", 6).unwrap();
        workspace.stage_primary(3, 3, &b"old"[..]).unwrap();
        let old = workspace.primary_stream_id().unwrap();
        let draft = workspace.create_temporary_stream("draft", 3).unwrap();
        workspace
            .stream_mut(draft)
            .unwrap()
            .write_all(b"new")
            .unwrap();
        {
            let replacement = workspace.prepare_primary_replacement(draft).unwrap();
            let mut bytes = [0; 3];
            replacement
                .buffer()
                .reader()
                .read_exact(&mut bytes)
                .unwrap();
            assert_eq!(&bytes, b"new");
        }
        assert_eq!(workspace.stream_id("extensionless").unwrap(), old);
        assert_eq!(workspace.stream_id("draft").unwrap(), draft);
        workspace
            .prepare_primary_replacement(draft)
            .unwrap()
            .promote();
        assert_eq!(workspace.stream_id("extensionless").unwrap(), draft);
        assert!(workspace.stream_info(old).is_err());
    }

    #[test]
    fn retained_primary_changes_identity_only_on_promotion() {
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 6).unwrap();
        workspace.stage_primary(3, 3, &b"old"[..]).unwrap();
        let old = workspace.primary_stream_id().unwrap();
        let candidate = workspace.create_temporary_stream("candidate", 3).unwrap();
        assert_eq!(
            workspace
                .prepare_primary_replacement(candidate)
                .unwrap()
                .retain_target(candidate)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        drop(
            workspace
                .prepare_primary_replacement(candidate)
                .unwrap()
                .retain_target(old)
                .unwrap(),
        );
        assert_eq!(workspace.primary_stream_id(), Some(old));
        assert!(!workspace.is_displaced(old));

        workspace
            .prepare_primary_replacement(candidate)
            .unwrap()
            .retain_target(old)
            .unwrap()
            .promote();
        assert_eq!(workspace.primary_stream_id(), Some(candidate));
        assert!(workspace.is_displaced(old));
        let mut bytes = [0; 3];
        workspace
            .stream_mut(old)
            .unwrap()
            .reader()
            .read_exact(&mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"old");
        assert!(workspace.create_temporary_stream("scratch", 1).is_err());
        assert!(workspace.release_displaced_stream(old));
        assert!(workspace.create_temporary_stream("scratch", 1).is_ok());
    }

    #[test]
    fn primary_backup_respects_slots_held_by_displaced_streams() {
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 32).unwrap();
        workspace.stage_primary(1, 1, &b"a"[..]).unwrap();
        let old = workspace.primary_stream_id().unwrap();
        let candidate = workspace.create_temporary_stream("candidate", 1).unwrap();
        workspace
            .prepare_primary_replacement(candidate)
            .unwrap()
            .retain_target(old)
            .unwrap()
            .promote();
        for index in 1..TEMPORARY_LIMIT {
            workspace
                .create_temporary_stream(&format!("file-{index}"), 1)
                .unwrap();
        }
        assert_eq!(
            workspace
                .stage_primary_backup("backup", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(workspace.release_displaced_stream(old));
        workspace.stage_primary_backup("backup", false).unwrap();
    }

    #[test]
    fn seeded_primary_survives_confirmed_saves_and_keeps_its_capacity() {
        let session = SessionId([1; 16]);
        let base = VersionId([2; 16]);
        let mut workspace = EditWorkspace::new(session, base, "extensionless", 8).unwrap();
        assert_eq!(
            workspace
                .stage_primary(4, 5, &b"abc"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            workspace
                .stage_primary(2, 5, &b"abc"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        workspace.stage_primary(3, 5, &b"abc"[..]).unwrap();
        let primary = workspace.primary_mut().unwrap();
        primary.seek(SeekFrom::Start(1)).unwrap();
        primary.write_all(b"X").unwrap();

        let version = VersionId([3; 16]);
        workspace.committed(version, true);
        assert_eq!(workspace.binding(), (session, version));
        let mut bytes = [0; 3];
        workspace
            .primary_mut()
            .unwrap()
            .reader()
            .read_exact(&mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"aXc");
        assert!(matches!(
            workspace.create_temporary("candidate", 4),
            Err(error) if error.kind() == io::ErrorKind::StorageFull
        ));
        workspace.create_temporary("candidate", 3).unwrap();
    }

    #[test]
    fn startup_reservation_admits_the_bounded_temporary_set() {
        let capacity = u64::from(super::super::DEFAULT_LOCAL_TRANSFER_BYTES);
        let budget = EditWorkspace::startup_temporary_budget(capacity);
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "primary", budget).unwrap();
        workspace.stage_primary(3, capacity, &b"old"[..]).unwrap();
        for index in 0..TEMPORARY_LIMIT {
            workspace
                .create_temporary_stream(&format!("scratch-{index}"), capacity)
                .unwrap();
        }
        assert!(matches!(
            workspace.create_temporary_stream("exceeds-count", 1),
            Err(error) if error.kind() == io::ErrorKind::StorageFull
        ));
        assert_eq!(
            EditWorkspace::startup_temporary_budget(MAX_NAMED_WORKSPACE_STREAM_BYTES),
            MAX_NAMED_WORKSPACE_STREAM_BYTES * 9
        );
    }

    #[test]
    fn collection_reservation_allows_more_files_with_both_limits_enforced() {
        let capacity = 65_536;
        let budget = EditWorkspace::collection_temporary_budget(capacity);
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "primary", budget)
                .unwrap()
                .with_collection_paths()
                .unwrap();
        workspace.stage_primary(3, capacity, &b"old"[..]).unwrap();
        for index in 0..COLLECTION_TEMPORARY_LIMIT {
            let path = format!("Data\\working-{index}");
            workspace
                .create_temporary(&path, capacity)
                .unwrap()
                .write_all(b"x")
                .unwrap();
        }
        assert!(
            matches!(workspace.create_temporary_stream("Data\\over-limit", 1),
            Err(error) if error.kind() == io::ErrorKind::StorageFull)
        );
        let released = workspace.stream_id("Data\\working-0").unwrap();
        workspace.discard_stream(released).unwrap();
        let too_large = workspace
            .create_temporary_stream("Data\\too-large", capacity + 1)
            .unwrap();
        assert_eq!(
            workspace
                .stream_mut(too_large)
                .unwrap()
                .set_len(capacity + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        workspace.discard_stream(too_large).unwrap();
        workspace
            .create_temporary_stream("Data\\replacement", capacity)
            .unwrap();
        assert_eq!(
            EditWorkspace::collection_temporary_budget(MAX_NAMED_WORKSPACE_STREAM_BYTES),
            MAX_NAMED_WORKSPACE_STREAM_BYTES * 17
        );
    }

    #[test]
    fn dynamic_budget_keeps_path_scope_and_charges_growth_with_wide_quotas() {
        let mut workspace = EditWorkspace::with_buffers(
            SessionId([1; 16]),
            VersionId([2; 16]),
            "primary",
            5_u64 << 30,
            EditBuffer::new,
        )
        .unwrap()
        .with_dynamic_budget()
        .unwrap();
        workspace.stage_primary(3, 131072, &b"old"[..]).unwrap();
        assert!(
            workspace
                .create_temporary_stream("outside\\file", 8)
                .is_err()
        );
        workspace.create_temporary_stream("replacement", 8).unwrap();
        let mut small = EditWorkspace::with_buffers(
            SessionId([1; 16]),
            VersionId([2; 16]),
            "primary",
            65536,
            EditBuffer::new,
        )
        .unwrap()
        .with_dynamic_budget()
        .unwrap();
        small.stage_primary(3, 131072, &b"old"[..]).unwrap();
        assert_eq!(
            small
                .primary_mut()
                .unwrap()
                .set_len(65537)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(small.primary_mut().unwrap().len(), 3);
    }

    #[test]
    fn collection_growth_charges_before_write_and_retains_failed_or_displaced_reservations() {
        let page = 64 * 1024_u64;
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 4 * page)
                .unwrap()
                .with_collection_paths()
                .unwrap();
        workspace.stage_primary(1, 4 * page, &b"p"[..]).unwrap();
        let first = workspace
            .create_temporary_stream("First", 4 * page)
            .unwrap();
        workspace
            .stream_mut(first)
            .unwrap()
            .write_all(b"a")
            .unwrap();
        let second = workspace
            .create_temporary_stream("Second", 4 * page)
            .unwrap();
        workspace
            .stream_mut(second)
            .unwrap()
            .set_len(2 * page)
            .unwrap();
        let denied = workspace
            .create_temporary_stream("Denied", 4 * page)
            .unwrap();
        assert_eq!(
            workspace
                .stream_mut(denied)
                .unwrap()
                .write_all(b"x")
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(workspace.stream_info(denied).unwrap().length, 0);
        workspace.stream_mut(second).unwrap().set_len(0).unwrap();
        assert_eq!(
            workspace
                .stream_mut(denied)
                .unwrap()
                .write_all(b"x")
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        workspace.discard_stream(second).unwrap();
        workspace
            .stream_mut(denied)
            .unwrap()
            .set_len(2 * page)
            .unwrap();
        assert_eq!(
            workspace
                .stream_mut(denied)
                .unwrap()
                .set_len(4 * page + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::FileTooLarge
        );
        workspace.stage_primary_backup("Backup", false).unwrap();
        assert_eq!(
            workspace
                .stream_mut(first)
                .unwrap()
                .set_len(2 * page)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
    }

    #[test]
    fn replacement_keeps_displaced_handles_and_reservations_until_release() {
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 8).unwrap();
        let old = workspace.create_temporary_stream("Target", 4).unwrap();
        let source = workspace.create_temporary_stream("Candidate", 4).unwrap();
        workspace
            .stream_mut(old)
            .unwrap()
            .write_all(b"old")
            .unwrap();
        workspace
            .stream_mut(source)
            .unwrap()
            .write_all(b"new")
            .unwrap();

        assert!(
            matches!(workspace.replace_stream_retaining_target(source, "Target", source),
            Err(error) if error.kind() == io::ErrorKind::NotFound)
        );
        assert_eq!(workspace.stream_id("Target").unwrap(), old);
        assert_eq!(workspace.stream_id("Candidate").unwrap(), source);
        workspace
            .replace_stream_retaining_target(source, "Target", old)
            .unwrap();
        assert_eq!(workspace.stream_id("Target").unwrap(), source);
        assert!(workspace.stream_id("Candidate").is_err());
        assert!(workspace.is_displaced(old));
        assert_eq!(workspace.stream_info(old).unwrap().length, 3);
        assert_eq!(
            workspace
                .buffers()
                .map(|(info, _)| info.id)
                .collect::<Vec<_>>(),
            [source]
        );
        assert!(matches!(workspace.create_temporary_stream("Third", 1),
            Err(error) if error.kind() == io::ErrorKind::StorageFull));
        workspace.stream_mut(old).unwrap().write_all(b"!").unwrap();
        let mut observed = Vec::new();
        workspace
            .stream_mut(old)
            .unwrap()
            .reader()
            .read_to_end(&mut observed)
            .unwrap();
        assert_eq!(observed, b"old!");
        observed.clear();
        workspace
            .stream_mut(source)
            .unwrap()
            .reader()
            .read_to_end(&mut observed)
            .unwrap();
        assert_eq!(observed, b"new");
        assert!(workspace.release_displaced_stream(old));
        assert!(!workspace.release_displaced_stream(old));
        assert!(workspace.stream_info(old).is_err());
        workspace.create_temporary_stream("Third", 4).unwrap();
    }

    #[test]
    fn workspace_reserves_capacity_and_preserves_replacement_on_failure() {
        let session = SessionId([1; 16]);
        let base = VersionId([2; 16]);
        let mut workspace = EditWorkspace::new(session, base, "extensionless", 8).unwrap();
        assert!(workspace.create_temporary(r"D:\other", 1).is_err());
        assert!(workspace.create_temporary("EXTENSIONLESS", 1).is_err());
        workspace
            .create_temporary("candidate", 5)
            .unwrap()
            .write_all(b"new")
            .unwrap();
        assert!(workspace.create_temporary("CANDIDATE", 2).is_err());
        workspace.replace_primary("CANDIDATE").unwrap();
        assert!(workspace.replace_primary("missing").is_err());
        let mut bytes = [0; 3];
        workspace
            .replacement()
            .unwrap()
            .reader()
            .read_exact(&mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"new");
        assert!(workspace.create_temporary("later", 4).is_err());

        let next = VersionId([3; 16]);
        workspace.committed(next, false);
        assert_eq!(workspace.binding(), (session, next));
        assert!(workspace.replacement().is_none());
        workspace.create_temporary("later", 4).unwrap();
        workspace.discard_temporary("later").unwrap();
        workspace.create_temporary("alternate.opaque", 8).unwrap();
    }
}
