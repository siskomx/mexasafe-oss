//! Bounded metadata pages for one restricted folder session.

use std::{collections::BTreeSet, num::NonZeroU64};

use crate::{
    RequestId, ResourceId, SessionId, VersionId,
    document::{self, Error, assemble, require_component, take},
    wire,
};

pub mod applications;
pub mod explorer;
pub mod selection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    pub session: SessionId,
    pub snapshot: [u8; 16],
    pub resource: ResourceId,
    pub version: VersionId,
}

impl Row {
    fn validate(self) -> Result<(), Error> {
        if [
            self.session.0,
            self.snapshot,
            self.resource.0,
            self.version.0,
        ]
        .contains(&[0; 16])
        {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }
}

const LIST: u8 = 112;
const PAGE: u8 = 113;
const LIST_WITH_NAVIGATION: u8 = 124;
const LIST_WITH_CHILD_REQUEST: u8 = 133;
const LIST_WITH_CHILDREN: u8 = 134;
const EMPTY: u8 = 154;
const EMPTY_WITH_PARENT: u8 = 215;
const CHECKING_DIRECTORY: u8 = 216;
const MORE: u8 = 1;
const REQUEST_PARENT: u8 = 2;
const REQUEST_CHILD: u8 = 4;
const DENIED: u8 = 129;
const UNAVAILABLE: u8 = 130;
const STALE: u8 = 131;
const UNCONFIRMED: u8 = 132;
pub const MAX_FILES: usize = 256;
pub const PAGE_FILES: usize = 16;
pub const MAX_CHILDREN: usize = 4096;
const MAX_PARENTS: usize = document::MAX_LOCATION_COMPONENTS - 1;
const REQUEST_BYTES: usize = wire::HEADER + 34;
pub const MAX_REPLY_BYTES: usize = wire::HEADER + 22 + MAX_PARENTS * 256 + PAGE_FILES * 304;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    pub snapshot: [u8; 16],
    pub offset: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub after: Option<Cursor>,
    pub include_navigation: bool,
    pub include_child_request: bool,
    pub include_children: bool,
    pub include_dates: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File<'a> {
    pub resource: ResourceId,
    pub version: VersionId,
    pub length: u64,
    pub name: &'a str,
    pub created_at: Option<NonZeroU64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page<'a> {
    pub snapshot: [u8; 16],
    pub more: bool,
    pub can_request_parent: bool,
    pub can_request_child: bool,
    pub parents: Vec<&'a str>,
    pub files: Vec<File<'a>>,
    pub children: Vec<&'a str>,
}

impl Page<'_> {
    pub fn empty(snapshot: [u8; 16]) -> Self {
        Self {
            snapshot,
            more: false,
            can_request_parent: false,
            can_request_child: false,
            parents: Vec::new(),
            files: Vec::new(),
            children: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    AccessDenied,
    Unavailable,
    StaleSnapshot,
    Unconfirmed,
    CheckingDirectory,
}

pub fn is_folder_request(frame: &[u8]) -> bool {
    matches!(
        frame.get(wire::HEADER - 1),
        Some(&LIST | &LIST_WITH_NAVIGATION | &LIST_WITH_CHILD_REQUEST | &LIST_WITH_CHILDREN)
    )
}

impl Request {
    pub fn next(self, page: &Page<'_>) -> Option<Cursor> {
        let offset = self.offset().checked_add(PAGE_FILES as u16)?;
        (page.more && usize::from(offset) < self.limit()).then_some(Cursor {
            snapshot: page.snapshot,
            offset,
        })
    }

    fn offset(self) -> u16 {
        self.after.map_or(0, |cursor| cursor.offset)
    }

    fn limit(self) -> usize {
        MAX_FILES
            + if self.include_children {
                MAX_CHILDREN
            } else {
                0
            }
    }

    fn validate(self) -> Result<(), Error> {
        if self.id.0 == [0; 16]
            || self.session.0 == [0; 16]
            || (self.include_child_request && !self.include_navigation)
            || (self.include_children && !self.include_child_request)
        {
            return Err(Error::InvalidLength);
        }
        if let Some(cursor) = self.after {
            let offset = usize::from(cursor.offset);
            if cursor.snapshot == [0; 16]
                || offset == 0
                || offset >= self.limit()
                || offset % PAGE_FILES != 0
            {
                return Err(Error::InvalidLength);
            }
        }
        Ok(())
    }

    pub fn encode(self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let suffix: &[u8] = if self.include_dates { &[1] } else { &[] };
        let mut frame = vec![0; REQUEST_BYTES + suffix.len()];
        let snapshot = self.after.map_or([0; 16], |cursor| cursor.snapshot);
        assemble(
            self.id,
            if self.include_children {
                LIST_WITH_CHILDREN
            } else if self.include_child_request {
                LIST_WITH_CHILD_REQUEST
            } else if self.include_navigation {
                LIST_WITH_NAVIGATION
            } else {
                LIST
            },
            &[
                &self.session.0,
                &snapshot,
                &self.offset().to_le_bytes(),
                suffix,
            ],
            &mut frame,
        )?;
        Ok(frame)
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    if !(REQUEST_BYTES..=REQUEST_BYTES + 1).contains(&frame.len()) {
        return Err(Error::InvalidLength);
    }
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if !matches!(
        tag,
        LIST | LIST_WITH_NAVIGATION | LIST_WITH_CHILD_REQUEST | LIST_WITH_CHILDREN
    ) {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let session = SessionId(take(&mut payload)?);
    let snapshot = take(&mut payload)?;
    let offset = u16::from_le_bytes(take(&mut payload)?);
    let include_dates = match payload {
        [] => false,
        [1] => true,
        _ => return Err(Error::InvalidLength),
    };
    let after = (snapshot != [0; 16] || offset != 0).then_some(Cursor { snapshot, offset });
    let request = Request {
        id,
        session,
        after,
        include_navigation: tag != LIST,
        include_child_request: matches!(tag, LIST_WITH_CHILD_REQUEST | LIST_WITH_CHILDREN),
        include_children: tag == LIST_WITH_CHILDREN,
        include_dates,
    };
    request.validate()?;
    Ok(request)
}

pub fn encode_reply(
    request: Request,
    outcome: Result<&Page<'_>, Failure>,
    output: &mut [u8],
) -> Result<usize, Error> {
    request.validate()?;
    let page = match outcome {
        Ok(page) => page,
        Err(failure) => {
            return assemble(
                request.id,
                match failure {
                    Failure::AccessDenied => DENIED,
                    Failure::Unavailable => UNAVAILABLE,
                    Failure::StaleSnapshot => STALE,
                    Failure::Unconfirmed => UNCONFIRMED,
                    Failure::CheckingDirectory => CHECKING_DIRECTORY,
                },
                &[],
                output,
            );
        }
    };
    if page.files.is_empty() && page.children.is_empty() {
        validate_empty_page(request, page)?;
        let tag = if page.can_request_parent {
            EMPTY_WITH_PARENT
        } else {
            EMPTY
        };
        return assemble(request.id, tag, &[&page.snapshot], output);
    }
    validate_page(request, request.offset(), page)?;
    let size = wire::HEADER
        + 21
        + usize::from(request.include_children)
        + page
            .parents
            .iter()
            .map(|name| 1 + name.len())
            .sum::<usize>()
        + page
            .files
            .iter()
            .map(|file| 41 + file.name.len())
            .sum::<usize>()
        + page
            .children
            .iter()
            .map(|name| 1 + name.len())
            .sum::<usize>()
        + usize::from(request.include_dates) * page.files.len() * 8;
    let mut remaining = output.get_mut(..size).ok_or(Error::InvalidLength)?;
    let flags = (u8::from(page.more) * MORE)
        | (u8::from(page.can_request_parent) * REQUEST_PARENT)
        | (u8::from(page.can_request_child) * REQUEST_CHILD);
    let prefix = assemble(
        request.id,
        PAGE,
        &[
            &page.snapshot,
            &request.offset().to_le_bytes(),
            &[flags, page.parents.len() as u8, page.files.len() as u8],
        ],
        remaining,
    )?;
    remaining = &mut remaining[prefix..];
    if request.include_children {
        let (count, rest) = remaining.split_first_mut().ok_or(Error::InvalidLength)?;
        *count = page.children.len() as u8;
        remaining = rest;
    }
    for name in &page.parents {
        write_name(&mut remaining, name);
    }
    for file in &page.files {
        let Some((fields, rest)) = remaining.split_first_chunk_mut::<40>() else {
            return Err(Error::InvalidLength);
        };
        fields[..16].copy_from_slice(&file.resource.0);
        fields[16..32].copy_from_slice(&file.version.0);
        fields[32..].copy_from_slice(&file.length.to_le_bytes());
        remaining = rest;
        write_name(&mut remaining, file.name);
    }
    for child in &page.children {
        write_name(&mut remaining, child);
    }
    if request.include_dates {
        for (field, file) in remaining.chunks_exact_mut(8).zip(&page.files) {
            field.copy_from_slice(&file.created_at.map_or(0, NonZeroU64::get).to_le_bytes());
        }
    }
    Ok(size)
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<Result<Page<'_>, Failure>, Error> {
    request.validate()?;
    if frame.len() > MAX_REPLY_BYTES {
        return Err(Error::TooLarge);
    }
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if id != request.id {
        return Err(Error::WrongResponse);
    }
    match tag {
        DENIED | UNAVAILABLE | STALE | UNCONFIRMED | CHECKING_DIRECTORY if !payload.is_empty() => {
            return Err(Error::InvalidLength);
        }
        DENIED => return Ok(Err(Failure::AccessDenied)),
        UNAVAILABLE => return Ok(Err(Failure::Unavailable)),
        STALE => return Ok(Err(Failure::StaleSnapshot)),
        UNCONFIRMED => return Ok(Err(Failure::Unconfirmed)),
        CHECKING_DIRECTORY => return Ok(Err(Failure::CheckingDirectory)),
        EMPTY | EMPTY_WITH_PARENT => {
            let mut page = Page::empty(payload.try_into().map_err(|_| Error::InvalidLength)?);
            page.can_request_parent = tag == EMPTY_WITH_PARENT;
            validate_empty_page(request, &page)?;
            return Ok(Ok(page));
        }
        PAGE => (),
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    }
    let snapshot = take(&mut payload)?;
    let offset = u16::from_le_bytes(take(&mut payload)?);
    let [flags, parents, files] = take(&mut payload)?;
    let children = if request.include_children {
        take::<1>(&mut payload)?[0]
    } else {
        0
    };
    if flags & !(MORE | REQUEST_PARENT | REQUEST_CHILD) != 0
        || usize::from(parents) > MAX_PARENTS
        || usize::from(files) + usize::from(children) > PAGE_FILES
    {
        return Err(Error::InvalidLength);
    }
    let mut page = Page {
        snapshot,
        more: flags & MORE != 0,
        can_request_parent: flags & REQUEST_PARENT != 0,
        can_request_child: flags & REQUEST_CHILD != 0,
        parents: Vec::with_capacity(parents.into()),
        files: Vec::with_capacity(files.into()),
        children: Vec::with_capacity(children.into()),
    };
    for _ in 0..parents {
        page.parents.push(read_name(&mut payload)?);
    }
    for _ in 0..files {
        page.files.push(File {
            resource: ResourceId(take(&mut payload)?),
            version: VersionId(take(&mut payload)?),
            length: u64::from_le_bytes(take(&mut payload)?),
            name: read_name(&mut payload)?,
            created_at: None,
        });
    }
    for _ in 0..children {
        page.children.push(read_name(&mut payload)?);
    }
    if request.include_dates {
        for file in &mut page.files {
            file.created_at = NonZeroU64::new(u64::from_le_bytes(take(&mut payload)?));
        }
    }
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    validate_page(request, offset, &page)?;
    Ok(Ok(page))
}

fn validate_empty_page(request: Request, page: &Page<'_>) -> Result<(), Error> {
    if request.after.is_some() {
        return Err(Error::WrongResponse);
    }
    let mut expected = Page::empty(page.snapshot);
    expected.can_request_parent = request.include_navigation && page.can_request_parent;
    if page.snapshot == [0; 16] || page != &expected {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

fn validate_page(request: Request, offset: u16, page: &Page<'_>) -> Result<(), Error> {
    if request.offset() != offset
        || request
            .after
            .is_some_and(|cursor| cursor.snapshot != page.snapshot)
    {
        return Err(Error::WrongResponse);
    }
    let count = page.files.len() + page.children.len();
    let end = usize::from(offset) + count;
    if page.snapshot == [0; 16]
        || page.parents.len() > MAX_PARENTS
        || !(1..=PAGE_FILES).contains(&count)
        || (!page.files.is_empty() && usize::from(offset) + page.files.len() > MAX_FILES)
        || (!page.children.is_empty() && (!request.include_children || !page.can_request_child))
        || (page.can_request_parent && (!request.include_navigation || page.parents.is_empty()))
        || (page.can_request_child && !request.include_child_request)
        || end > request.limit()
        || (page.more && (count != PAGE_FILES || end == request.limit()))
    {
        return Err(Error::InvalidLength);
    }
    for parent in &page.parents {
        require_component(parent)?;
    }
    if !page
        .children
        .iter()
        .all(|name| selection::valid_child_name(name))
        || !page.children.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(Error::InvalidName);
    }
    let mut seen = BTreeSet::new();
    for file in &page.files {
        require_component(file.name)?;
        if file.resource.0 == [0; 16] || file.version.0 == [0; 16] || !seen.insert(file.resource) {
            return Err(Error::InvalidLength);
        }
    }
    if !page
        .files
        .windows(2)
        .all(|pair| pair[0].name < pair[1].name)
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn read_name<'a>(input: &mut &'a [u8]) -> Result<&'a str, Error> {
    let [length] = take(input)?;
    let (bytes, rest) = input
        .split_at_checked(length.into())
        .ok_or(Error::InvalidLength)?;
    *input = rest;
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidName)
}

fn write_name(output: &mut &mut [u8], name: &str) {
    let (bytes, rest) = std::mem::take(output).split_at_mut(1 + name.len());
    bytes[0] = name.len() as u8;
    bytes[1..].copy_from_slice(name.as_bytes());
    *output = rest;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_folder_reply_carries_no_paths_or_rows_and_can_offer_parent_navigation() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            after: None,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: true,
        };
        let mut frame = [0; REQUEST_BYTES];
        let page = Page::empty([3; 16]);
        let used = encode_reply(request, Ok(&page), &mut frame).unwrap();
        assert_eq!(used, wire::HEADER + 16);
        assert_eq!(decode_reply(request, &frame[..used]), Ok(Ok(page)));
        assert!(decode_reply(request, &frame[..used + 1]).is_err());
        let continuation = Request {
            after: Some(Cursor {
                snapshot: [3; 16],
                offset: PAGE_FILES as u16,
            }),
            ..request
        };
        assert_eq!(
            decode_reply(continuation, &frame[..used]),
            Err(Error::WrongResponse)
        );
        let mut invalid = Page::empty([3; 16]);
        invalid.parents.push("private");
        assert_eq!(
            encode_reply(request, Ok(&invalid), &mut frame),
            Err(Error::InvalidLength)
        );
        let mut up = Page::empty([3; 16]);
        up.can_request_parent = true;
        let used = encode_reply(request, Ok(&up), &mut frame).unwrap();
        assert_eq!(used, wire::HEADER + 16);
        assert_eq!(decode_reply(request, &frame[..used]), Ok(Ok(up)));
        assert!(decode_reply(continuation, &frame[..used]).is_err());
        assert!(
            decode_reply(
                Request {
                    include_navigation: false,
                    ..request
                },
                &frame[..used]
            )
            .is_err()
        );
    }

    #[test]
    fn subfolder_discovery_supports_mixed_and_subfolder_only_pages() {
        let first = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            after: None,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: true,
        };
        assert_eq!(decode_request(&first.encode().unwrap()).unwrap(), first);
        let labels: Vec<_> = (0..PAGE_FILES - 1)
            .map(|index| format!("Folder {index:02}"))
            .collect();
        let mut page = Page {
            snapshot: [3; 16],
            more: true,
            can_request_parent: false,
            can_request_child: true,
            parents: Vec::new(),
            children: labels.iter().map(String::as_str).collect(),
            files: vec![File {
                resource: ResourceId([4; 16]),
                version: VersionId([5; 16]),
                length: 32,
                name: "notes",
                created_at: NonZeroU64::new(1_738_012_620),
            }],
        };
        let mut frame = [0; MAX_REPLY_BYTES];
        let used = encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(first, &frame[..used]).unwrap().unwrap(), page);
        assert!(decode_reply(first, &frame[..used - 1]).is_err());
        let legacy = Request {
            include_dates: false,
            ..first
        };
        assert!(decode_reply(legacy, &frame[..used]).is_err());
        let legacy_used = encode_reply(legacy, Ok(&page), &mut frame).unwrap();
        assert_eq!(legacy_used + 8, used);
        assert_eq!(
            decode_reply(legacy, &frame[..legacy_used])
                .unwrap()
                .unwrap()
                .files[0]
                .created_at,
            None
        );
        assert!(decode_reply(first, &frame[..legacy_used]).is_err());
        assert!(is_folder_request(&first.encode().unwrap()));
        let mut invalid = first.encode().unwrap();
        invalid[REQUEST_BYTES] = 2;
        assert!(decode_request(&invalid).is_err());
        encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert!(
            decode_reply(
                Request {
                    include_children: false,
                    ..first
                },
                &frame[..used]
            )
            .is_err()
        );
        let next = Request {
            after: first.next(&page),
            ..first
        };
        page.files.clear();
        page.children = vec!["Schedule", "Team"];
        page.more = false;
        let used = encode_reply(next, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(next, &frame[..used]).unwrap().unwrap(), page);
        assert!(decode_reply(first, &frame[..used]).is_err());
        page.children.swap(0, 1);
        assert!(encode_reply(next, Ok(&page), &mut frame).is_err());
        page.children.swap(0, 1);
        let used = encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(first, &frame[..used]), Ok(Ok(page)));
    }

    #[test]
    fn folder_pages_bind_names_and_continuations_to_the_request() {
        let first = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            after: None,
            include_navigation: true,
            include_child_request: false,
            include_children: false,
            include_dates: false,
        };
        assert_eq!(decode_request(&first.encode().unwrap()).unwrap(), first);
        let labels: Vec<_> = (0..PAGE_FILES)
            .map(|index| format!("file {index:02}"))
            .collect();
        let files = labels
            .iter()
            .enumerate()
            .map(|(index, name)| File {
                resource: ResourceId([index as u8 + 1; 16]),
                version: VersionId([3; 16]),
                length: 1u64 << 33,
                name,
                created_at: None,
            })
            .collect();
        let mut page = Page {
            snapshot: [4; 16],
            more: true,
            can_request_parent: true,
            can_request_child: false,
            children: Vec::new(),
            parents: vec!["Planning"],
            files,
        };
        let mut frame = [0; MAX_REPLY_BYTES];
        let used = encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(first, &frame[..used]).unwrap().unwrap(), page);
        let child_request = Request {
            include_child_request: true,
            include_children: false,
            ..first
        };
        assert_eq!(
            decode_request(&child_request.encode().unwrap()).unwrap(),
            child_request
        );
        page.can_request_child = true;
        assert!(encode_reply(first, Ok(&page), &mut frame).is_err());
        let child_used = encode_reply(child_request, Ok(&page), &mut frame).unwrap();
        assert_eq!(
            decode_reply(child_request, &frame[..child_used])
                .unwrap()
                .unwrap(),
            page
        );
        assert!(decode_reply(first, &frame[..child_used]).is_err());
        page.can_request_child = false;
        encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert!(decode_reply(first, &frame[..used - 1]).is_err());
        assert!(decode_reply(first, &frame[..used + 1]).is_err());
        let legacy = Request {
            include_navigation: false,
            include_child_request: false,
            include_children: false,
            ..first
        };
        assert_eq!(decode_request(&legacy.encode().unwrap()).unwrap(), legacy);
        assert!(decode_reply(legacy, &frame[..used]).is_err());
        assert!(encode_reply(legacy, Ok(&page), &mut frame).is_err());
        frame[wire::HEADER + 18] |= 0x80;
        assert!(decode_reply(first, &frame[..used]).is_err());
        frame[wire::HEADER + 18] &= !0x80;

        let cursor = first.next(&page).unwrap();
        let second = Request {
            id: RequestId([5; 16]),
            after: Some(cursor),
            ..first
        };
        assert_eq!(decode_request(&second.encode().unwrap()).unwrap(), second);
        let misaligned = Cursor {
            offset: cursor.offset + 1,
            ..cursor
        };
        assert!(
            (Request {
                after: Some(misaligned),
                ..second
            })
            .encode()
            .is_err()
        );
        assert!(matches!(
            decode_reply(second, &frame[..used]),
            Err(Error::WrongResponse)
        ));

        page.files.truncate(1);
        assert!(encode_reply(second, Ok(&page), &mut frame).is_err());
        page.more = false;
        let used = encode_reply(second, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(second, &frame[..used]).unwrap().unwrap(), page);
        frame[wire::HEADER] ^= 1;
        assert!(matches!(
            decode_reply(second, &frame[..used]),
            Err(Error::WrongResponse)
        ));
        let used = encode_reply(first, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(first, &frame[..used]).unwrap().unwrap(), page);
        assert_eq!(first.next(&page), None);
        page.can_request_parent = false;
        let used = encode_reply(legacy, Ok(&page), &mut frame).unwrap();
        assert_eq!(decode_reply(legacy, &frame[..used]).unwrap().unwrap(), page);
        page.files[0].name = "../secret";
        assert!(matches!(
            encode_reply(second, Ok(&page), &mut frame),
            Err(Error::InvalidName)
        ));
    }
}
