//! Transfer bounded logical records between encrypted snapshots and SQLite.

use rusqlite::{Connection, OptionalExtension, params};
use vault_protocol::database::{MAX_VALUE_BYTES, RecordId};
use zeroize::Zeroizing;

use super::{Error, Put};

const HEADER_BYTES: usize = 8;
pub(super) const EMPTY_SNAPSHOT: [u8; HEADER_BYTES + 4] = *b"MXDBR\0\x01\0\0\0\0\0";
const MAX_ROWS: u32 = 1024;
pub(super) const MAX_IMAGE_BYTES: usize =
    EMPTY_SNAPSHOT.len() + MAX_ROWS as usize * (16 + 8 + 2 + MAX_VALUE_BYTES);

pub(super) struct Reading {
    pub revision: u64,
    pub value: Zeroizing<Vec<u8>>,
}

pub(super) struct Database(Connection);

impl Database {
    pub(super) fn empty() -> Result<Self, Error> {
        let connection = Connection::open_in_memory()?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode=MEMORY", [], |row| row.get(0))?;
        connection.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA temp_store=MEMORY;
             CREATE TABLE records(
                 id BLOB PRIMARY KEY CHECK(length(id)=16),
                 revision INTEGER NOT NULL CHECK(revision>0),
                 value BLOB NOT NULL CHECK(length(value) BETWEEN 1 AND 512)
             ) STRICT, WITHOUT ROWID;",
        )?;
        let temporary: i64 = connection.pragma_query_value(None, "temp_store", |row| row.get(0))?;
        if journal != "memory" || temporary != 2 {
            return Err(Error::InvalidImage);
        }
        Ok(Self(connection))
    }

    pub(super) fn from_snapshot(
        bytes: &[u8],
        check: impl Fn() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut rest = bytes
            .strip_prefix(&EMPTY_SNAPSHOT[..HEADER_BYTES])
            .ok_or(Error::InvalidImage)?;
        let count = u32::from_le_bytes(take(&mut rest)?);
        if count > MAX_ROWS {
            return Err(Error::InvalidImage);
        }
        let mut database = Self::empty()?;
        let tx = database.0.transaction()?;
        {
            let mut insert = tx.prepare("INSERT INTO records VALUES(?1,?2,?3)")?;
            let mut last = [0; 16];
            for _ in 0..count {
                check()?;
                let id = take::<16>(&mut rest)?;
                let revision = i64::from_le_bytes(take(&mut rest)?);
                let length = usize::from(u16::from_le_bytes(take(&mut rest)?));
                if id <= last || revision <= 0 || !(1..=MAX_VALUE_BYTES).contains(&length) {
                    return Err(Error::InvalidImage);
                }
                let (value, next) = rest.split_at_checked(length).ok_or(Error::InvalidImage)?;
                rest = next;
                insert.execute(params![id.as_slice(), revision, value])?;
                last = id;
            }
        }
        if !rest.is_empty() {
            return Err(Error::InvalidImage);
        }
        tx.commit()?;
        Ok(database)
    }

    pub(super) fn snapshot(
        &self,
        check: impl Fn() -> Result<(), Error>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let count = self
            .0
            .query_row("SELECT count(*) FROM records", [], |row| {
                row.get::<_, u32>(0)
            })?;
        if count > MAX_ROWS {
            return Err(Error::InvalidImage);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_IMAGE_BYTES));
        bytes.extend(&EMPTY_SNAPSHOT[..HEADER_BYTES]);
        bytes.extend(count.to_le_bytes());
        let mut statement = self
            .0
            .prepare("SELECT id, revision, value FROM records ORDER BY id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check()?;
            let id: [u8; 16] = row.get(0)?;
            let revision: i64 = row.get(1)?;
            let value = row.get_ref(2)?.as_blob().map_err(|_| Error::InvalidImage)?;
            bytes.extend(id);
            bytes.extend(revision.to_le_bytes());
            bytes.extend((value.len() as u16).to_le_bytes());
            bytes.extend(value);
        }
        Ok(bytes)
    }

    pub(super) fn read(&self, id: RecordId) -> Result<Option<Reading>, Error> {
        self.0
            .query_row(
                "SELECT revision,value FROM records WHERE id=?1",
                [id.0.as_slice()],
                |row| {
                    let value = row
                        .get_ref(1)?
                        .as_blob()
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                    Ok(Reading {
                        revision: row.get::<_, i64>(0)? as u64,
                        value: Zeroizing::new(value.to_vec()),
                    })
                },
            )
            .optional()
            .map_err(Error::Engine)
    }

    pub(super) fn put(&mut self, change: Put<'_>) -> Result<u64, Error> {
        if change.id.0 == [0; 16] || !(1..=MAX_VALUE_BYTES).contains(&change.value.len()) {
            return Err(Error::InvalidInput);
        }
        let expected = i64::try_from(change.expected_revision).map_err(|_| Error::InvalidInput)?;
        let next = expected.checked_add(1).ok_or(Error::InvalidInput)?;
        let tx = self.0.transaction()?;
        let changed = if expected == 0 {
            tx.execute(
                "INSERT INTO records VALUES(?1,1,?2) ON CONFLICT(id) DO NOTHING",
                params![change.id.0.as_slice(), change.value],
            )?
        } else {
            tx.execute(
                "UPDATE records SET revision=?1,value=?2 WHERE id=?3 AND revision=?4",
                params![next, change.value, change.id.0.as_slice(), expected],
            )?
        };
        if changed != 1 {
            return Err(Error::Conflict);
        }
        if expected == 0 {
            let count: u32 = tx.query_row("SELECT count(*) FROM records", [], |row| row.get(0))?;
            if count > MAX_ROWS {
                return Err(Error::Capacity);
            }
        }
        tx.commit()?;
        Ok(next as u64)
    }
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, tail) = rest.split_first_chunk().ok_or(Error::InvalidImage)?;
    *rest = tail;
    Ok(*head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_parser_rejects_duplicate_records_and_damaged_lengths() {
        let mut database = Database::empty().unwrap();
        for id in [RecordId([1; 16]), RecordId([2; 16])] {
            database
                .put(Put {
                    id,
                    expected_revision: 0,
                    value: b"x",
                })
                .unwrap();
        }
        let good = database.snapshot(|| Ok(())).unwrap();
        let first = EMPTY_SNAPSHOT.len();
        let second = first + 16 + 8 + 2 + 1;

        let mut damaged = good.clone();
        damaged[second..second + 16].fill(1);
        assert!(matches!(
            Database::from_snapshot(&damaged, || Ok(())),
            Err(Error::InvalidImage)
        ));

        damaged = good.clone();
        damaged[first + 16..first + 16 + 8].fill(0);
        assert!(matches!(
            Database::from_snapshot(&damaged, || Ok(())),
            Err(Error::InvalidImage)
        ));

        damaged = good.clone();
        damaged[first + 16 + 8..first + 16 + 8 + 2].fill(0xff);
        assert!(matches!(
            Database::from_snapshot(&damaged, || Ok(())),
            Err(Error::InvalidImage)
        ));

        assert!(matches!(
            Database::from_snapshot(&good[..good.len() - 1], || Ok(())),
            Err(Error::InvalidImage)
        ));
        damaged = good;
        damaged.push(0);
        assert!(matches!(
            Database::from_snapshot(&damaged, || Ok(())),
            Err(Error::InvalidImage)
        ));
    }
}
