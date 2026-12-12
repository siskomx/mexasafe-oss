use vault_editor::text::Text;
use vault_protocol::{
    VersionId,
    database::{Access, BackupKind, MAX_VALUE_BYTES, RecordId, valid_restore_time},
};
use zeroize::Zeroizing;

pub const LABELS: [&str; 3] = [
    "Record ID (32 hexadecimal digits)",
    "Expected revision (0 creates a new record)",
    "Value (UTF-8 text)",
];
const FIELD_LIMITS: [usize; 3] = [32, 19, MAX_VALUE_BYTES];

pub enum Action {
    Read(RecordId),
    Write(Write),
    Delete {
        record: RecordId,
        expected_revision: u64,
    },
    Backup(BackupKind),
    Restore {
        unix_seconds: u64,
    },
}

pub struct Write {
    pub record: RecordId,
    pub expected_revision: u64,
    pub value: Zeroizing<Vec<u8>>,
}

pub struct Form {
    pub fields: [Text; 3],
    pub focus: usize,
    pub access: Option<Access>,
    pub status: &'static str,
    pub busy: bool,
    reconcile: bool,
    review: Option<Action>,
    loaded_value: Option<(u64, Zeroizing<Vec<u8>>)>,
}

impl Form {
    pub fn new() -> Self {
        Self {
            fields: std::array::from_fn(|_| empty()),
            focus: 0,
            access: None,
            status: "Connecting to the protected database…",
            busy: false,
            reconcile: false,
            review: None,
            loaded_value: None,
        }
    }

    pub fn permits_read(&self) -> bool {
        matches!(self.access, Some(Access::Read | Access::ReadWrite))
    }

    pub fn permits_write(&self) -> bool {
        matches!(self.access, Some(Access::Write | Access::ReadWrite))
            || self
                .access
                .is_some_and(|access| Access::SCOPED_WRITE.contains(&access))
    }

    pub fn can_review_write(&self) -> bool {
        self.require_operation(true).is_ok()
    }

    pub fn editable(&self) -> bool {
        !self.busy
            && self.review.is_none()
            && self.access.is_some()
            && match self.access {
                Some(Access::Restore) => self.focus == 2,
                Some(Access::Backup) => self.focus == 1,
                Some(Access::Delete) => self.focus < 2,
                _ => self.focus == 0 || self.permits_write(),
            }
    }

    pub fn insert(&mut self, ch: char) -> bool {
        if !self.editable() {
            return false;
        }
        if match self.focus {
            0 => !ch.is_ascii_hexdigit(),
            1 => !ch.is_ascii_digit(),
            _ => !valid_character(ch),
        } {
            return false;
        }
        if self.fields[self.focus].content().len() + ch.len_utf8() > FIELD_LIMITS[self.focus] {
            self.status = "This field has reached its size limit.";
            return true;
        }
        if self.fields[self.focus].insert(ch).is_ok() {
            self.edited();
        }
        true
    }

    pub fn edited(&mut self) {
        if self.focus == 0 {
            self.fields[1] = empty();
            self.fields[2] = empty();
            self.loaded_value = None;
        }
    }

    fn require_operation(&self, write: bool) -> Result<(), &'static str> {
        if self.busy || self.access.is_none() || self.review.is_some() {
            return Err("The connector is unavailable for a new request.");
        }
        if write && !self.permits_write() || !write && !self.permits_read() {
            return Err("This operation is outside the approved scope.");
        }
        if write && self.reconcile {
            return Err(
                "The previous write is unconfirmed. Reopen and check the record before writing again.",
            );
        }
        Ok(())
    }

    fn record(&self) -> Result<RecordId, &'static str> {
        let text = self.fields[0].content();
        let id = (text.len() == 32 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| u128::from_str_radix(text, 16).ok())
            .flatten()
            .filter(|id| *id != 0)
            .ok_or("Enter a nonzero record ID as 32 hexadecimal digits.")?;
        Ok(RecordId(id.to_be_bytes()))
    }

    pub fn read(&self) -> Result<Action, &'static str> {
        self.require_operation(false)?;
        Ok(Action::Read(self.record()?))
    }

    pub fn review_write(&mut self) -> Result<(), &'static str> {
        self.require_operation(true)?;
        let action = match self.access {
            Some(Access::Backup) => match self.fields[1].content() {
                "1" => Action::Backup(BackupKind::Full),
                "2" => Action::Backup(BackupKind::Log),
                _ => return Err("Enter 1 for a full backup or 2 for a transaction log backup."),
            },
            Some(Access::Restore) => Action::Restore {
                unix_seconds: utc_timestamp(self.fields[2].content())
                    .ok_or("Enter a UTC time as YYYY-MM-DD HH:MM:SS.")?,
            },
            _ => self.prepare_record_change()?,
        };
        self.review = Some(action);
        Ok(())
    }

    fn prepare_record_change(&self) -> Result<Action, &'static str> {
        let record = self.record()?;
        let expected_revision = self.fields[1]
            .content()
            .parse::<u64>()
            .ok()
            .filter(|rev| *rev < i64::MAX as u64)
            .ok_or("Enter the expected revision. Use 0 to create a new record.")?;
        match self.access {
            Some(Access::Delete | Access::Update) if expected_revision == 0 => {
                return Err("Enter the current nonzero record revision.");
            }
            Some(Access::Create) if expected_revision != 0 => {
                return Err("Use expected revision 0 for a new record.");
            }
            Some(Access::Delete) => {
                return Ok(Action::Delete {
                    record,
                    expected_revision,
                });
            }
            _ => {}
        }
        let value = self.fields[2].encoded();
        if value.is_empty() || value.len() > MAX_VALUE_BYTES {
            return Err("Enter between 1 and 512 bytes of text.");
        }
        Ok(Action::Write(Write {
            record,
            expected_revision,
            value,
        }))
    }

    pub fn pending_write(&self) -> Option<&Write> {
        match self.review.as_ref()? {
            Action::Write(write) => Some(write),
            _ => None,
        }
    }

    pub fn pending_operation(&self) -> Option<&Action> {
        self.review.as_ref()
    }

    pub fn labels(&self) -> [&'static str; 3] {
        match self.access {
            Some(Access::Backup) => ["", "Backup type (1 full, 2 transaction log)", ""],
            Some(Access::Restore) => ["", "", "Restore to UTC (YYYY-MM-DD HH:MM:SS)"],
            Some(Access::Delete) => [LABELS[0], "Expected revision", ""],
            _ => LABELS,
        }
    }

    pub fn previous_value(&self, write: &Write) -> Option<&str> {
        let (revision, value) = self.loaded_value.as_ref()?;
        if *revision != write.expected_revision {
            return None;
        }
        std::str::from_utf8(value).ok()
    }

    pub fn cancel_review(&mut self) {
        self.review = None;
        self.status = "Review canceled. No change was submitted.";
    }

    pub fn confirm_write(&mut self) -> Result<Action, &'static str> {
        let action = self.review.take().ok_or("There is no change to confirm.")?;
        self.require_operation(true)?;
        Ok(action)
    }

    pub fn loaded(&mut self, revision: u64, value: &[u8]) {
        self.busy = false;
        self.loaded_value = None;
        let result = std::str::from_utf8(value)
            .ok()
            .filter(|text| text.chars().all(valid_character))
            .and_then(|_| Text::open(VersionId([0; 16]), value).ok());
        if let Some(field) = result {
            self.loaded_value = Some((revision, Zeroizing::new(value.to_vec())));
            self.fields[1] = revision_field(revision);
            self.fields[2] = field;
            self.status = "Record loaded.";
        } else {
            self.fields[1] = empty();
            self.fields[2] = empty();
            self.status = "This connector displays single-line UTF-8 values.";
        }
    }

    pub fn missing(&mut self) {
        self.busy = false;
        self.loaded_value = None;
        self.fields[1] = revision_field(0);
        self.fields[2] = empty();
        self.status = "No record exists for this ID.";
    }

    pub fn written(&mut self, revision: u64) {
        self.busy = false;
        self.loaded_value = None;
        self.fields[1] = revision_field(revision);
        self.status = "Change committed.";
    }

    pub fn failed(&mut self, status: &'static str, uncertain: bool) {
        self.busy = false;
        self.reconcile |= uncertain;
        self.status = status;
    }

    pub fn clear(&mut self, status: &'static str) {
        *self = Self::new();
        self.status = status;
    }
}

fn utc_timestamp(text: &str) -> Option<u64> {
    let [
        year @ ..,
        b'-',
        m0,
        m1,
        b'-',
        d0,
        d1,
        b' ',
        h0,
        h1,
        b':',
        i0,
        i1,
        b':',
        s0,
        s1,
    ] = text.as_bytes()
    else {
        return None;
    };
    if year.len() != 4 || !year.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let parse = |a: u8, b: u8| {
        (a.is_ascii_digit() && b.is_ascii_digit())
            .then(|| u64::from(a - b'0') * 10 + u64::from(b - b'0'))
    };
    let year = std::str::from_utf8(year).ok()?.parse::<u64>().ok()?;
    let month = usize::try_from(parse(*m0, *m1)?).ok()?;
    let day = parse(*d0, *d1)?;
    let hour = parse(*h0, *h1)?;
    let minute = parse(*i0, *i1)?;
    let second = parse(*s0, *s1)?;
    let leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let months = [
        31,
        28 + u64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970
        || month == 0
        || day == 0
        || day > *months.get(month - 1)?
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = (1970..year).map(|y| 365 + u64::from(leap(y))).sum::<u64>()
        + months[..month - 1].iter().sum::<u64>()
        + day
        - 1;
    let unix = days * 86_400 + hour * 3_600 + minute * 60 + second;
    valid_restore_time(unix).then_some(unix)
}

fn empty() -> Text {
    Text::open(VersionId([0; 16]), b"").expect("empty text is always representable")
}

fn revision_field(revision: u64) -> Text {
    Text::open(VersionId([0; 16]), revision.to_string().as_bytes())
        .expect("revision is ASCII digits")
}

fn valid_character(ch: char) -> bool {
    !ch.is_control() && !matches!(ch, '\u{2028}' | '\u{2029}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_sql_server_actions_require_exact_inputs() {
        let mut form = Form::new();
        form.access = Some(Access::Delete);
        form.fields[0] =
            Text::open(VersionId([0; 16]), b"00000000000000000000000000000001").unwrap();
        form.fields[1] = revision_field(0);
        assert!(form.review_write().is_err());
        form.fields[1] = revision_field(3);
        form.review_write().unwrap();
        assert!(matches!(
            form.confirm_write(),
            Ok(Action::Delete {
                expected_revision: 3,
                ..
            })
        ));
        form.access = Some(Access::Backup);
        form.fields[1] = revision_field(2);
        form.review_write().unwrap();
        assert!(matches!(
            form.confirm_write(),
            Ok(Action::Backup(BackupKind::Log))
        ));
        form.access = Some(Access::Restore);
        form.fields[2] = Text::open(VersionId([0; 16]), b"2000-02-29 12:00:00").unwrap();
        form.review_write().unwrap();
        assert!(matches!(
            form.confirm_write(),
            Ok(Action::Restore {
                unix_seconds: 951_825_600
            })
        ));
        assert_eq!(utc_timestamp("2100-02-29 12:00:00"), None);
        assert_eq!(utc_timestamp("1970-01-01 00:00:01"), Some(1));
        assert_eq!(utc_timestamp("1970-01-01 00:00:01Z"), None);
    }

    #[test]
    fn form_preserves_compare_revision_and_discards_previous_row_when_id_changes() {
        let mut form = Form::new();
        form.access = Some(Access::ReadWrite);
        for ch in "00000000000000000000000000000001".chars() {
            assert!(form.insert(ch));
        }
        assert!(matches!(form.read(), Ok(Action::Read(RecordId(id))) if id[15] == 1));
        form.loaded(7, b"verified row");
        form.review_write().unwrap();
        assert_eq!(
            form.previous_value(form.pending_write().unwrap()),
            Some("verified row")
        );
        let Ok(Action::Write(Write {
            record,
            expected_revision,
            value,
        })) = form.confirm_write()
        else {
            panic!("expected authorized write");
        };
        assert_eq!(record.0[15], 1);
        assert_eq!(expected_revision, 7);
        assert_eq!(&**value, b"verified row");
        form.written(8);
        assert_eq!(form.fields[1].content(), "8");
        assert!(form.loaded_value.is_none());
        form.fields[0].backspace();
        form.edited();
        assert!(form.fields[1].content().is_empty());
        assert!(form.fields[2].content().is_empty());
        assert!(form.read().is_err());
        assert_eq!(LABELS.len(), form.fields.len());
    }

    #[test]
    fn form_limits_write_only_and_unknown_results_and_clears_on_close() {
        let mut form = Form::new();
        form.access = Some(Access::Write);
        for ch in "00000000000000000000000000000001".chars() {
            form.insert(ch);
        }
        assert!(form.read().is_err());
        form.missing();
        form.focus = 2;
        for _ in 0..MAX_VALUE_BYTES {
            assert!(form.insert('a'));
        }
        assert!(form.insert('é'));
        assert_eq!(form.fields[2].content().len(), MAX_VALUE_BYTES);
        form.review_write().unwrap();
        assert_eq!(form.pending_write().unwrap().expected_revision, 0);
        form.confirm_write().unwrap();
        form.failed("Unconfirmed", true);
        assert!(!form.can_review_write());
        assert!(form.review_write().is_err());
        form.clear("Closed");
        assert!(form.fields.iter().all(|field| field.content().is_empty()));
        assert!(!form.editable());
    }

    #[test]
    fn review_requires_explicit_confirmation_and_is_discarded_on_lock() {
        let mut form = Form::new();
        form.access = Some(Access::ReadWrite);
        for ch in "00000000000000000000000000000001".chars() {
            form.insert(ch);
        }
        form.loaded(5, b"new value");
        form.focus = 2;

        assert!(form.confirm_write().is_err());
        form.review_write().unwrap();
        assert!(!form.insert('!'));
        assert!(form.read().is_err());
        assert!(form.review_write().is_err());
        form.cancel_review();
        assert!(form.confirm_write().is_err());
        assert_eq!(form.fields[2].content(), "new value");

        form.review_write().unwrap();
        form.access = Some(Access::Read);
        assert!(form.confirm_write().is_err());
        assert!(form.pending_write().is_none());

        form.access = Some(Access::ReadWrite);
        form.review_write().unwrap();
        form.clear("Locked");
        assert!(form.pending_write().is_none());
        assert!(form.confirm_write().is_err());
    }
}
