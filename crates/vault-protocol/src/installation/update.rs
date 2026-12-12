//! Interpret protected update metadata written by signed Windows maintenance.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedUpdate {
    pub installed_version: String,
    pub candidate_version: String,
    pub architecture: String,
    pub candidate_signer: String,
    pub desktop_task_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateReview {
    NoneAvailable,
    Available(ReviewedUpdate),
    InProgress { candidate_version: String },
}

pub(crate) fn review(transition: Option<&str>, offer: Option<&str>) -> Option<UpdateReview> {
    let active = match transition {
        Some(text) => {
            let [
                format,
                phase,
                installed,
                candidate,
                original_hash,
                candidate_hash,
                startup,
            ] = fields(text)?;
            if format != "1"
                || !newer(installed, candidate)
                || !hashes_differ(original_hash, candidate_hash)
                || !matches!(startup, "auto" | "delayed-auto" | "demand" | "disabled")
            {
                return None;
            }
            match phase {
                "prepared" | "committed" | "cancelling" => {
                    return Some(UpdateReview::InProgress {
                        candidate_version: candidate.to_owned(),
                    });
                }
                "installed" => Some((candidate, candidate_hash)),
                "cancelled" => Some((installed, original_hash)),
                _ => return None,
            }
        }
        None => None,
    };

    let Some(offer) = offer else {
        return Some(UpdateReview::NoneAvailable);
    };
    let (offer, desktop_task_id) = match offer.rsplit_once('\t') {
        Some((base, task)) if hex(task, 32) => (base, Some(task.to_owned())),
        _ => (offer, None),
    };
    let [
        format,
        installed,
        candidate,
        architecture,
        installed_signer,
        candidate_signer,
        original_hash,
        candidate_hash,
    ] = fields(offer)?;
    if format != "1"
        || !newer(installed, candidate)
        || !matches!(architecture, "x64" | "ARM64")
        || !hash(installed_signer)
        || !hash(candidate_signer)
        || !hashes_differ(original_hash, candidate_hash)
    {
        return None;
    }
    if active.is_some_and(|active| active != (installed, original_hash)) {
        return Some(UpdateReview::NoneAvailable);
    }
    Some(UpdateReview::Available(ReviewedUpdate {
        installed_version: installed.to_owned(),
        candidate_version: candidate.to_owned(),
        architecture: architecture.to_owned(),
        candidate_signer: candidate_signer.to_owned(),
        desktop_task_id,
    }))
}

fn fields<const N: usize>(text: &str) -> Option<[&str; N]> {
    let mut result = [""; N];
    let mut parts = text.split('\t');
    for field in &mut result {
        *field = parts.next()?;
    }
    parts.next().is_none().then_some(result)
}

fn version(text: &str) -> Option<[i32; 3]> {
    let mut numbers = [0; 3];
    let mut parts = text.split('.');
    for number in &mut numbers {
        let part = parts.next()?;
        if !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

fn newer(installed: &str, candidate: &str) -> bool {
    version(installed)
        .zip(version(candidate))
        .is_some_and(|(installed, candidate)| candidate > installed)
}

fn hash(text: &str) -> bool {
    hex(text, 64)
}

fn hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
}

fn hashes_differ(first: &str, second: &str) -> bool {
    hash(first) && hash(second) && first != second
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_review_binds_the_active_version_and_exact_manifest() {
        let first = "A".repeat(64);
        let second = "B".repeat(64);
        let third = "C".repeat(64);
        let cancelled = format!("1\tcancelled\t1.1.0\t1.2.0\t{first}\t{second}\tdemand");
        let offer = format!("1\t1.1.0\t1.3.0\tARM64\t{first}\t{first}\t{first}\t{third}");
        assert!(matches!(
            review(Some(&cancelled), Some(&offer)),
            Some(UpdateReview::Available(_))
        ));
        let installed = cancelled.replace("cancelled", "installed");
        assert_eq!(
            review(Some(&installed), Some(&offer)),
            Some(UpdateReview::NoneAvailable)
        );
        assert!(matches!(
            review(
                Some(&installed.replace("installed", "committed")),
                Some(&offer)
            ),
            Some(UpdateReview::InProgress { .. })
        ));
        assert!(review(None, Some(&offer.replace("1.3.0", "1.03.0"))).is_none());
        assert!(review(None, Some(&offer.replace("ARM64", "x86"))).is_none());
        let task = "D".repeat(32);
        let with_task = format!("{offer}\t{task}");
        let Some(UpdateReview::Available(approved)) = review(None, Some(&with_task)) else {
            panic!("expected a reviewed task");
        };
        assert_eq!(approved.desktop_task_id.as_deref(), Some(task.as_str()));
        assert!(review(None, Some(&format!("{offer}\tunknown-task"))).is_none());
    }
}
