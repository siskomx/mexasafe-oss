//! Review installed content app policy for a file in a live metadata session.

use crate::{ProfileId, RequestId, SessionId, broker::Refusal, prompt, wire};

use super::{Error, assemble, take};

const LIST: u8 = 204;
const PAGE: u8 = 205;
const LIST_WITH_ISSUES: u8 = 229;
const PAGE_WITH_ISSUES: u8 = 230;
const LIST_WITH_INTEGRATION: u8 = 243;
const PAGE_WITH_INTEGRATION: u8 = 244;
pub const REQUEST_BYTES: usize = wire::HEADER + 32;
pub const PAGE_LIMIT: usize = 8;
const MAX_LABEL: usize = 255;
pub const REPLY_BYTES: usize = wire::HEADER + 3 + PAGE_LIMIT * (23 + MAX_LABEL);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detail {
    Basic,
    Verification,
    Integration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub after: Option<ProfileId>,
    pub detail: Detail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VerificationIssue {
    ProfileIncomplete = 1,
    ImageMissing = 2,
    ImageChanged = 3,
    ImageUnverified = 4,
    PublisherUnverified = 5,
    DependencyUnverified = 6,
    WorkspaceUnavailable = 7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Endpoint {
    Unspecified,
    Broker,
    ReadHandle,
    ReadHandleWithWriteBack,
    NamedWorkspace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Integration {
    pub endpoint: Endpoint,
    pub transfer_limit: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub profile: ProfileId,
    pub label: String,
    pub editable: bool,
    pub verified: bool,
    pub issue: Option<VerificationIssue>,
    pub integration: Option<Integration>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

impl Request {
    pub fn encode(self) -> Result<[u8; REQUEST_BYTES], Error> {
        if [self.id.0, self.session.0].contains(&[0; 16])
            || self.after.is_some_and(|profile| profile.0 == [0; 16])
        {
            return Err(Error::InvalidLength);
        }
        let mut frame = [0; REQUEST_BYTES];
        let after = self.after.map_or([0; 16], |profile| profile.0);
        let tag = match self.detail {
            Detail::Basic => LIST,
            Detail::Verification => LIST_WITH_ISSUES,
            Detail::Integration => LIST_WITH_INTEGRATION,
        };
        assemble(self.id, tag, &[&self.session.0, &after], &mut frame)?;
        Ok(frame)
    }

    fn reply_tag(self) -> u8 {
        match self.detail {
            Detail::Basic => PAGE,
            Detail::Verification => PAGE_WITH_ISSUES,
            Detail::Integration => PAGE_WITH_INTEGRATION,
        }
    }
}

pub fn is_request(frame: &[u8]) -> bool {
    matches!(
        frame.get(wire::HEADER - 1).copied(),
        Some(LIST | LIST_WITH_ISSUES | LIST_WITH_INTEGRATION)
    )
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    let detail = match tag {
        LIST => Detail::Basic,
        LIST_WITH_ISSUES => Detail::Verification,
        LIST_WITH_INTEGRATION => Detail::Integration,
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    };
    let session = SessionId(take(&mut payload)?);
    let after = take(&mut payload)?;
    if !payload.is_empty() || [id.0, session.0].contains(&[0; 16]) {
        return Err(Error::InvalidLength);
    }
    Ok(Request {
        id,
        session,
        after: (after != [0; 16]).then_some(ProfileId(after)),
        detail,
    })
}

pub fn encode_reply(
    request: Request,
    result: Result<Page, Refusal>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let tag = request.reply_tag();
    let page = match result {
        Ok(page) => page,
        Err(Refusal::Denied) => return assemble(request.id, tag, &[&[1]], output),
        Err(Refusal::Unavailable) => return assemble(request.id, tag, &[&[2]], output),
    };
    if page.entries.len() > PAGE_LIMIT || (page.more && page.entries.len() != PAGE_LIMIT) {
        return Err(Error::InvalidLength);
    }
    let mut payload = Vec::with_capacity(REPLY_BYTES - wire::HEADER);
    payload.extend([0, page.entries.len() as u8, u8::from(page.more)]);
    let mut previous = request.after.unwrap_or(ProfileId([0; 16]));
    for entry in page.entries {
        if entry.profile <= previous
            || entry.label.len() > MAX_LABEL
            || prompt::validate_label(&entry.label).is_err()
        {
            return Err(Error::InvalidName);
        }
        if entry.verified && entry.issue.is_some() {
            return Err(Error::WrongResponse);
        }
        let issue = if request.detail == Detail::Basic {
            0
        } else {
            entry.issue.map_or(0, |issue| issue as u8)
        };
        payload.extend(entry.profile.0);
        payload.push(u8::from(entry.editable) | (u8::from(entry.verified) << 1) | (issue << 2));
        payload.push(entry.label.len() as u8);
        payload.extend_from_slice(entry.label.as_bytes());
        if request.detail == Detail::Integration {
            let integration = entry.integration.ok_or(Error::WrongResponse)?;
            validate_integration(integration, entry.verified)?;
            payload.push(integration.endpoint as u8);
            payload.extend_from_slice(&integration.transfer_limit.to_le_bytes());
        }
        previous = entry.profile;
    }
    assemble(request.id, tag, &[&payload], output)
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<Result<Page, Refusal>, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != request.reply_tag() || id != request.id || frame.len() > REPLY_BYTES {
        return Err(Error::WrongResponse);
    }
    match take::<1>(&mut payload)? {
        [1] if payload.is_empty() => return Ok(Err(Refusal::Denied)),
        [2] if payload.is_empty() => return Ok(Err(Refusal::Unavailable)),
        [0] => {}
        _ => return Err(Error::WrongResponse),
    }
    let [count, more] = take(&mut payload)?;
    let count = usize::from(count);
    if count > PAGE_LIMIT || more > 1 || (more == 1 && count != PAGE_LIMIT) {
        return Err(Error::InvalidLength);
    }
    let mut entries = Vec::with_capacity(count);
    let mut previous = request.after.unwrap_or(ProfileId([0; 16]));
    for _ in 0..count {
        let profile = ProfileId(take(&mut payload)?);
        let [flags, length] = take(&mut payload)?;
        let (label, rest) = payload
            .split_at_checked(usize::from(length))
            .ok_or(Error::InvalidLength)?;
        payload = rest;
        let label = std::str::from_utf8(label).map_err(|_| Error::InvalidName)?;
        if profile <= previous || prompt::validate_label(label).is_err() {
            return Err(Error::InvalidName);
        }
        let verified = flags & 2 != 0;
        let issue = match (request.detail != Detail::Basic, verified, flags >> 2) {
            (_, _, 0) => None,
            (true, false, 1) => Some(VerificationIssue::ProfileIncomplete),
            (true, false, 2) => Some(VerificationIssue::ImageMissing),
            (true, false, 3) => Some(VerificationIssue::ImageChanged),
            (true, false, 4) => Some(VerificationIssue::ImageUnverified),
            (true, false, 5) => Some(VerificationIssue::PublisherUnverified),
            (true, false, 6) => Some(VerificationIssue::DependencyUnverified),
            (true, false, 7) => Some(VerificationIssue::WorkspaceUnavailable),
            _ => return Err(Error::WrongResponse),
        };
        let integration = if request.detail == Detail::Integration {
            let endpoint = match take::<1>(&mut payload)? {
                [0] => Endpoint::Unspecified,
                [1] => Endpoint::Broker,
                [2] => Endpoint::ReadHandle,
                [3] => Endpoint::ReadHandleWithWriteBack,
                [4] => Endpoint::NamedWorkspace,
                _ => return Err(Error::WrongResponse),
            };
            let integration = Integration {
                endpoint,
                transfer_limit: u32::from_le_bytes(take(&mut payload)?),
            };
            validate_integration(integration, verified)?;
            Some(integration)
        } else {
            None
        };
        entries.push(Entry {
            profile,
            label: label.to_owned(),
            editable: flags & 1 != 0,
            verified,
            issue,
            integration,
        });
        previous = profile;
    }
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    Ok(Ok(Page {
        entries,
        more: more != 0,
    }))
}

fn validate_integration(integration: Integration, verified: bool) -> Result<(), Error> {
    // The policy row stays a page-aligned 32-bit bound; generic staging sizes larger streams.
    if !(1..=u32::MAX & !65535).contains(&integration.transfer_limit)
        || (verified && integration.endpoint == Endpoint::Unspecified)
    {
        return Err(Error::WrongResponse);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_policy_reasons_require_detailed_request() {
        for detail in [Detail::Basic, Detail::Verification, Detail::Integration] {
            let with_issues = detail != Detail::Basic;
            let integration = Integration {
                endpoint: Endpoint::NamedWorkspace,
                transfer_limit: super::super::DEFAULT_LOCAL_TRANSFER_BYTES,
            };
            let request = Request {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                after: None,
                detail,
            };
            let encoded = request.encode().unwrap();
            assert!(is_request(&encoded));
            assert_eq!(decode_request(&encoded).unwrap(), request);

            let issue = VerificationIssue::ImageChanged;
            let page = Page {
                entries: vec![Entry {
                    profile: ProfileId([3; 16]),
                    label: "Configured app".into(),
                    editable: true,
                    verified: false,
                    issue: Some(issue),
                    integration: Some(integration),
                }],
                more: false,
            };
            let mut reply = [0; REPLY_BYTES];
            let used = encode_reply(request, Ok(page), &mut reply).unwrap();
            let decoded = decode_reply(request, &reply[..used]).unwrap().unwrap();
            assert_eq!(decoded.entries[0].issue, with_issues.then_some(issue));
            assert!(!decoded.entries[0].verified);
            assert_eq!(
                decoded.entries[0].integration,
                (detail == Detail::Integration).then_some(integration)
            );
            if detail == Detail::Integration {
                assert!(decode_reply(request, &reply[..used - 1]).is_err());
                let endpoint = used - 5;
                let saved = reply[endpoint];
                reply[endpoint] = u8::MAX;
                assert!(decode_reply(request, &reply[..used]).is_err());
                reply[endpoint] = saved;
                let mut invalid_limit = reply;
                invalid_limit[used - 4..used].fill(0);
                assert!(decode_reply(request, &invalid_limit[..used]).is_err());
            }

            let flags = &mut reply[wire::HEADER + 3 + 16];
            *flags = if with_issues { *flags | 2 } else { *flags | 4 };
            assert!(matches!(
                decode_reply(request, &reply[..used]),
                Err(Error::WrongResponse)
            ));
        }
    }
}
