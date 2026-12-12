//! Sealed, durable application review requests. A request conveys no app grant.

pub(super) const SCHEMA: &str = "
    CREATE TABLE app_review_requests (
        ticket BLOB PRIMARY KEY CHECK(length(ticket)=16),
        requester BLOB NOT NULL CHECK(length(requester)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX app_reviews_by_requester ON app_review_requests(requester, ticket);
";

#[cfg(any(windows, test))]
pub(crate) use storage::{AppReview, Decision};

#[cfg(any(windows, test))]
mod storage {
    use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
    use vault_core::policy::PrincipalId;
    use vault_protocol::{
        ProfileId, RequestId,
        broker::app_review::{Candidate, MAX_CANDIDATE_BYTES, PAGE_LIMIT},
    };
    use zeroize::Zeroizing;

    use super::super::{
        Error, Ledger,
        record::{SEALED_RECORD_OVERHEAD, open_payload, seal_payload},
    };

    const HEADER: [u8; 8] = *b"MXAPRV\x01\0";
    const MAX_REQUESTS_PER_ACCOUNT: i64 = 256;
    const MAX_REQUESTS_PER_VAULT: i64 = 4096;
    const MAX_BODY: i64 = (SEALED_RECORD_OVERHEAD + 16 + MAX_CANDIDATE_BYTES + 81) as i64;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Decision {
        Pending,
        Declined,
        Approved {
            profile: ProfileId,
            digest: [u8; 32],
            revision: [u8; 32],
        },
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) struct AppReview {
        pub requester: PrincipalId,
        pub ticket: RequestId,
        pub generation: [u8; 16],
        pub candidate: Candidate<String>,
        pub decision: Decision,
    }

    impl Ledger {
        pub(crate) fn queue_app_review(
            &self,
            requester: PrincipalId,
            ticket: RequestId,
            generation: [u8; 16],
            candidate: Candidate<&str>,
        ) -> Result<(), Error> {
            if [requester.0, ticket.0, generation].contains(&[0; 16]) {
                return Err(Error::InvalidRecord);
            }
            let review = AppReview {
                requester,
                ticket,
                generation,
                candidate: candidate.into_owned(),
                decision: Decision::Pending,
            };
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
            if let Some(previous) = self.read_app_review(&tx, ticket)? {
                return if previous.requester == requester
                    && previous.generation == generation
                    && previous.candidate == review.candidate
                {
                    Ok(())
                } else {
                    Err(Error::InvalidRecord)
                };
            }
            let total: i64 =
                tx.query_row("SELECT count(*) FROM app_review_requests", [], |row| {
                    row.get(0)
                })?;
            let owned: i64 = tx.query_row(
                "SELECT count(*) FROM app_review_requests WHERE requester=?1",
                [requester.0],
                |row| row.get(0),
            )?;
            if total >= MAX_REQUESTS_PER_VAULT || owned >= MAX_REQUESTS_PER_ACCOUNT {
                return Err(Error::AuditCapacity);
            }
            let sealed = self.seal_app_review(&review, Decision::Pending)?;
            tx.execute(
                "INSERT INTO app_review_requests(ticket,requester,body) VALUES(?1,?2,?3)",
                params![ticket.0, requester.0, sealed],
            )?;
            tx.commit().map_err(Error::DurabilityUnknown)
        }

        pub(crate) fn own_app_reviews(
            &self,
            requester: PrincipalId,
            after: Option<RequestId>,
        ) -> Result<(Vec<AppReview>, bool), Error> {
            if requester.0 == [0; 16] {
                return Err(Error::InvalidRecord);
            }
            let mut statement = self.connection.prepare(
                "SELECT ticket, substr(body,1,?3) FROM app_review_requests
                 WHERE requester=?1 AND ticket>?2 ORDER BY ticket LIMIT ?4",
            )?;
            let mut rows = statement.query(params![
                requester.0,
                after.map_or([0; 16], |id| id.0),
                MAX_BODY + 1,
                (PAGE_LIMIT + 1) as i64,
            ])?;
            let mut entries = Vec::with_capacity(PAGE_LIMIT);
            let mut more = false;
            while let Some(row) = rows.next()? {
                if entries.len() == PAGE_LIMIT {
                    more = true;
                    break;
                }
                let ticket = RequestId(row.get(0)?);
                let sealed: Vec<u8> = row.get(1)?;
                entries.push(self.open_app_review(requester, ticket, &sealed)?);
            }
            Ok((entries, more))
        }

        pub(crate) fn app_review_for_maintenance(
            &self,
            ticket: RequestId,
        ) -> Result<Option<AppReview>, Error> {
            self.read_app_review(&self.connection, ticket)
        }

        pub(crate) fn decide_app_review(
            &self,
            review: &AppReview,
            decision: Decision,
        ) -> Result<(), Error> {
            if decision == Decision::Pending {
                return Err(Error::InvalidRecord);
            }
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
            let actual = self
                .read_app_review(&tx, review.ticket)?
                .ok_or(Error::InvalidRecord)?;
            if &actual != review {
                return Err(Error::InvalidRecord);
            }
            if actual.decision == decision {
                return Ok(());
            }
            if actual.decision != Decision::Pending {
                return Err(Error::InvalidRecord);
            }
            let sealed = self.seal_app_review(&actual, decision)?;
            if tx.execute(
                "UPDATE app_review_requests SET body=?2 WHERE ticket=?1",
                params![review.ticket.0, sealed],
            )? != 1
            {
                return Err(Error::InvalidRecord);
            }
            tx.commit().map_err(Error::DurabilityUnknown)
        }

        fn read_app_review(
            &self,
            connection: &rusqlite::Connection,
            ticket: RequestId,
        ) -> Result<Option<AppReview>, Error> {
            let row: Option<([u8; 16], Vec<u8>)> = connection
                .query_row(
                    "SELECT requester, substr(body,1,?2) FROM app_review_requests WHERE ticket=?1",
                    params![ticket.0, MAX_BODY + 1],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            row.map(|(owner, sealed)| self.open_app_review(PrincipalId(owner), ticket, &sealed))
                .transpose()
        }

        fn seal_app_review(
            &self,
            review: &AppReview,
            decision: Decision,
        ) -> Result<Vec<u8>, Error> {
            let mut plain = Zeroizing::new(review.generation.to_vec());
            review
                .candidate
                .encode(&mut plain)
                .map_err(|_| Error::InvalidRecord)?;
            match decision {
                Decision::Pending => {}
                Decision::Declined => plain.push(1),
                Decision::Approved {
                    profile,
                    digest,
                    revision,
                } => {
                    if profile.0 == [0; 16] || digest == [0; 32] || revision == [0; 32] {
                        return Err(Error::InvalidRecord);
                    }
                    plain.push(2);
                    plain.extend(profile.0);
                    plain.extend(digest);
                    plain.extend(revision);
                }
            }
            let context = self.app_review_context(review.requester, review.ticket);
            seal_payload(&self.key, HEADER, &context, plain)
        }

        fn open_app_review(
            &self,
            requester: PrincipalId,
            ticket: RequestId,
            sealed: &[u8],
        ) -> Result<AppReview, Error> {
            let context = self.app_review_context(requester, ticket);
            let plain = open_payload(&self.key, HEADER, &context, sealed)?;
            let (generation, mut tail) = plain
                .split_first_chunk::<16>()
                .ok_or(Error::InvalidRecord)?;
            let candidate = Candidate::decode(&mut tail).map_err(|_| Error::InvalidRecord)?;
            if [requester.0, ticket.0, *generation].contains(&[0; 16]) {
                return Err(Error::InvalidRecord);
            }
            let decision = match tail {
                [] => Decision::Pending,
                [1] => Decision::Declined,
                [2, rest @ ..] => {
                    let (profile, rest) =
                        rest.split_first_chunk::<16>().ok_or(Error::InvalidRecord)?;
                    let (digest, revision) =
                        rest.split_first_chunk::<32>().ok_or(Error::InvalidRecord)?;
                    let revision: [u8; 32] =
                        revision.try_into().map_err(|_| Error::InvalidRecord)?;
                    if *profile == [0; 16] || *digest == [0; 32] || revision == [0; 32] {
                        return Err(Error::InvalidRecord);
                    }
                    Decision::Approved {
                        profile: ProfileId(*profile),
                        digest: *digest,
                        revision,
                    }
                }
                _ => return Err(Error::InvalidRecord),
            };
            Ok(AppReview {
                requester,
                ticket,
                generation: *generation,
                candidate: candidate.into_owned(),
                decision,
            })
        }

        fn app_review_context(&self, requester: PrincipalId, ticket: RequestId) -> [u8; 48] {
            let mut context = [0; 48];
            context[..16].copy_from_slice(&self.key.vault.0);
            context[16..32].copy_from_slice(&requester.0);
            context[32..].copy_from_slice(&ticket.0);
            context
        }
    }
}
