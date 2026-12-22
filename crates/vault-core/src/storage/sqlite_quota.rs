//! Logical encrypted-byte limits, updated in the same transaction as storage.

use rusqlite::{Connection, params};

use super::sqlite::Error;

const SCHEMA: &str = "
    CREATE TABLE quota (kind INTEGER PRIMARY KEY CHECK(kind BETWEEN 1 AND 3),
        used INTEGER NOT NULL CHECK(used >= 0),
        ceiling INTEGER NOT NULL CHECK(ceiling >= used)) STRICT;
";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaKind {
    Object,
    Manifest,
    Commit,
}

impl QuotaKind {
    fn id(self) -> i64 {
        match self {
            Self::Object => 1,
            Self::Manifest => 2,
            Self::Commit => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaLimits {
    pub object_bytes: u64,
    pub manifest_bytes: u64,
    pub commit_bytes: u64,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            object_bytes: 64 * 1024 * 1024 * 1024,
            // Each save rewrites its directory listing, so large folders need
            // far more listing space than one copy of the tree. Commits are
            // never pruned; this allows over six million of them.
            manifest_bytes: 16 * 1024 * 1024 * 1024,
            commit_bytes: 1024 * 1024 * 1024,
        }
    }
}

impl QuotaLimits {
    pub(super) fn validate(self) -> Result<(), Error> {
        if [self.object_bytes, self.manifest_bytes, self.commit_bytes]
            .into_iter()
            .any(|limit| limit > i64::MAX as u64)
        {
            return Err(Error::InvalidQuota);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub used: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaUsage {
    pub objects: Budget,
    pub manifests: Budget,
    pub commits: Budget,
}

impl QuotaUsage {
    /// Preflight the logical charges. The actual writes also charge quota
    /// transactionally to account for intervening changes.
    pub fn require_capacity(self, bytes: QuotaLimits) -> Result<(), Error> {
        for (kind, budget, additional) in [
            (QuotaKind::Object, self.objects, bytes.object_bytes),
            (QuotaKind::Manifest, self.manifests, bytes.manifest_bytes),
            (QuotaKind::Commit, self.commits, bytes.commit_bytes),
        ] {
            let remaining = budget
                .limit
                .checked_sub(budget.used)
                .ok_or(Error::InvalidQuota)?;
            if additional > remaining {
                return Err(Error::QuotaExceeded(kind));
            }
        }
        Ok(())
    }
}

pub(super) fn usage(connection: &Connection) -> Result<QuotaUsage, Error> {
    Ok(QuotaUsage {
        objects: read(connection, QuotaKind::Object)?,
        manifests: read(connection, QuotaKind::Manifest)?,
        commits: read(connection, QuotaKind::Commit)?,
    })
}

pub(super) fn set_limits(connection: &Connection, limits: QuotaLimits) -> Result<(), Error> {
    limits.validate()?;
    for (kind, limit) in [
        (QuotaKind::Object, limits.object_bytes),
        (QuotaKind::Manifest, limits.manifest_bytes),
        (QuotaKind::Commit, limits.commit_bytes),
    ] {
        let updated = connection.execute(
            "UPDATE quota SET ceiling=?2 WHERE kind=?1 AND used<=?2",
            params![kind.id(), limit as i64],
        )?;
        if updated != 1 {
            read(connection, kind)?;
            return Err(Error::QuotaExceeded(kind));
        }
    }
    Ok(())
}

pub(super) fn add(connection: &Connection, kind: QuotaKind, bytes: u64) -> Result<(), Error> {
    let bytes = i64::try_from(bytes).map_err(|_| Error::InvalidQuota)?;
    let updated = connection.execute(
        "UPDATE quota SET used=used+?2 WHERE kind=?1 AND ?2 <= ceiling-used",
        params![kind.id(), bytes],
    )?;
    if updated != 1 {
        // A missing budget is an integrity failure rather than exhaustion.
        read(connection, kind)?;
        return Err(Error::QuotaExceeded(kind));
    }
    Ok(())
}

pub(super) fn subtract(connection: &Connection, kind: QuotaKind, bytes: i64) -> Result<(), Error> {
    if bytes < 0 {
        return Err(Error::InvalidQuota);
    }
    let updated = connection.execute(
        "UPDATE quota SET used=used-?2 WHERE kind=?1 AND ?2 <= used",
        params![kind.id(), bytes],
    )?;
    if updated != 1 {
        return Err(Error::InvalidQuota);
    }
    Ok(())
}

pub(super) fn initialize(
    connection: &Connection,
    limits: QuotaLimits,
    migrate_existing: bool,
) -> Result<(), Error> {
    limits.validate()?;
    connection.execute_batch(SCHEMA)?;
    for (kind, limit, sql) in [
        (
            QuotaKind::Object,
            limits.object_bytes,
            "SELECT coalesce(sum(length(body)),0) FROM object_parts",
        ),
        (
            QuotaKind::Manifest,
            limits.manifest_bytes,
            "SELECT coalesce(sum(length(body)),0) FROM manifests",
        ),
        (
            QuotaKind::Commit,
            limits.commit_bytes,
            "SELECT coalesce(sum(length(body)),0) FROM commits",
        ),
    ] {
        let used: i64 = if migrate_existing {
            connection.query_row(sql, [], |row| row.get(0))?
        } else {
            0
        };
        // Do not make old retained data unreadable if it already exceeds a
        // default budget. Leave that tier with no space for additions.
        let limit = (limit as i64).max(used);
        connection.execute(
            "INSERT INTO quota(kind,used,ceiling) VALUES(?1,?2,?3)",
            params![kind.id(), used, limit],
        )?;
    }
    Ok(())
}

fn read(connection: &Connection, kind: QuotaKind) -> Result<Budget, Error> {
    let (used, limit): (i64, i64) = connection.query_row(
        "SELECT used,ceiling FROM quota WHERE kind=?1",
        [kind.id()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if used < 0 || limit < used {
        return Err(Error::InvalidQuota);
    }
    Ok(Budget {
        used: used as u64,
        limit: limit as u64,
    })
}
