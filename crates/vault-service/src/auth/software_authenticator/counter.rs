//! Retain issued counters across restarts of the disposable sharing fixture.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub(super) struct CounterJournal {
    file: File,
    last: u32,
    failed: bool,
}

impl CounterJournal {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (entries, partial) = bytes.as_chunks::<4>();
        if !partial.is_empty() {
            return Err(invalid_counter());
        }
        let mut last = 0;
        for entry in entries {
            let next = u32::from_be_bytes(*entry);
            if next <= last {
                return Err(invalid_counter());
            }
            last = next;
        }
        Ok(Self {
            file,
            last,
            failed: false,
        })
    }

    pub(super) fn last(&self) -> u32 {
        self.last
    }

    pub(super) fn record(&mut self, counter: u32) -> io::Result<()> {
        if self.failed || counter <= self.last {
            return Err(invalid_counter());
        }
        // If an append or flush fails, issuing another assertion could leave
        // a partial record followed by a valid record. Refuse further writes.
        self.failed = true;
        self.file.write_all(&counter.to_be_bytes())?;
        self.file.sync_all()?;
        self.last = counter;
        self.failed = false;
        Ok(())
    }
}

fn invalid_counter() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid sharing fixture counter journal",
    )
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::VaultId;

    use super::*;
    use crate::{
        auth::{ledger::CurrentEnrollment, software_authenticator::SoftwareAuthenticator},
        coordinator::Coordinator,
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let name = format!(
                "mexasafe-fixture-counter-{:032x}",
                u128::from_be_bytes(random)
            );
            let path = std::env::temp_dir().join(name);
            File::create_new(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn restarted_software_fixture_advances_past_the_host_counter() {
        let journal = Scratch::new();
        let recipient = RecipientIdentity {
            vault: VaultId([1; 16]),
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Credential,
        };
        let authority = Coordinator::new([5; 8], 1, Vec::new());
        let new_fixture = || {
            SoftwareAuthenticator::from_folder_first_seed(
                recipient,
                "sharing-counter.test",
                &[6; 32],
            )
        };
        let mut key = new_fixture();
        key.track_remote_assertions(&journal.0).unwrap();
        let prf = [7; 32];
        let make_enrollment = |counter| CurrentEnrollment {
            credential: new_fixture().enrollment(prf).enrolled().unwrap(),
            counter,
        };
        let validate =
            |key: &mut SoftwareAuthenticator, enrolled: &CurrentEnrollment, challenge| {
                let request = enrolled.request(challenge).unwrap();
                key.verify_fixture_approval(&authority, enrolled, challenge, &request)
                    .unwrap()
                    .observed_counter()
            };
        let local = validate(&mut key, &make_enrollment(0), [8; 32]);
        let host = validate(&mut key, &make_enrollment(local), [9; 32]);
        assert!(host > local);
        drop(key);

        let mut restarted = new_fixture();
        assert!(restarted.restore_fixture_counter(&make_enrollment(local), prf));
        restarted.track_remote_assertions(&journal.0).unwrap();
        assert!(validate(&mut restarted, &make_enrollment(host), [10; 32]) > host);
    }

    #[test]
    fn sharing_fixture_rejects_a_torn_or_repeated_counter_record() {
        let torn = Scratch::new();
        fs::write(&torn.0, [0, 0, 0]).unwrap();
        assert!(
            matches!(CounterJournal::open(&torn.0), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );

        let repeated = Scratch::new();
        let value = 1u32.to_be_bytes();
        fs::write(&repeated.0, [value, value].concat()).unwrap();
        assert!(
            matches!(CounterJournal::open(&repeated.0), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
    }
}
