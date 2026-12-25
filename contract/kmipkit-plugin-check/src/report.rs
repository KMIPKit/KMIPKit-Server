//! The report: what it says first, how a person reads it, and its JSON.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit_plugin::LoadedLibrary;
use openssl::hash::{MessageDigest, hash};
use serde_json::{Value, json};

use crate::{Check, Outcome, Report};

/// A library of somebody else that the plugin said it loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    /// Where the plugin says it loaded it from.
    pub path: String,
    /// The SHA-256 the plugin says its file has.
    pub sha256: [u8; 32],
    /// What the checker found when it read that file itself.
    pub file: FileHash,
}

/// What the checker found of the file of a [`Library`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileHash {
    /// The file has the SHA-256 the plugin said.
    Same,
    /// The file has another.
    Different,
    /// The checker could not read the file: it is of another user, or of
    /// another machine.
    NotRead,
}

impl Library {
    /// Reads the file of a library the plugin declared.
    pub(crate) fn read(declared: &LoadedLibrary) -> Library {
        let sum = std::fs::read(&declared.path)
            .ok()
            .and_then(|file| hash(MessageDigest::sha256(), &file).ok());
        let file = match sum {
            Some(sum) if *sum == declared.sha256 => FileHash::Same,
            Some(_) => FileHash::Different,
            None => FileHash::NotRead,
        };
        Library {
            path: declared.path.clone(),
            sha256: declared.sha256,
            file,
        }
    }

    fn hex(&self) -> String {
        self.sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

impl FileHash {
    fn words(self) -> &'static str {
        match self {
            FileHash::Same => "the file has it",
            FileHash::Different => "the file has another",
            FileHash::NotRead => "the file was not read",
        }
    }

    fn word(self) -> &'static str {
        match self {
            FileHash::Same => "same",
            FileHash::Different => "different",
            FileHash::NotRead => "not_read",
        }
    }
}

/// Today, in UTC, as `2026-12-25`.
pub(crate) fn today() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    date(seconds / 86_400)
}

/// The date of a day counted from the first of January of 1970.
fn date(days: u64) -> String {
    // The calendar from a count of days: "chrono-Compatible Low-Level Date
    // Algorithms", Howard Hinnant, `civil_from_days`. Eras of 400 years
    // that begin on a first of March.
    let days = days + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let (month, next_year) = match month {
        0..=9 => (month + 3, 0),
        _ => (month - 9, 1),
    };
    let year = year_of_era + era * 400 + next_year;
    format!("{year:04}-{month:02}-{day:02}")
}

impl Outcome {
    /// The word of the JSON, and of the totals.
    fn word(&self) -> &'static str {
        match self {
            Outcome::Passed => "passed",
            Outcome::Failed(_) => "failed",
            Outcome::Skipped(_) => "not_declared",
            Outcome::NotTried(_) => "not_tried",
        }
    }

    fn why(&self) -> Option<&str> {
        match self {
            Outcome::Passed => None,
            Outcome::Failed(why) | Outcome::Skipped(why) | Outcome::NotTried(why) => Some(why),
        }
    }
}

impl Report {
    /// Whether no check failed.
    ///
    /// It does not say that every check passed: a check the plugin does not
    /// declare, and one that was not tried, fail nobody. The report says
    /// which they are.
    pub fn passed(&self) -> bool {
        self.count("failed") == 0
    }

    fn count(&self, word: &str) -> usize {
        let has = |check: &&Check| check.outcome.word() == word;
        self.checks.iter().filter(has).count()
    }

    /// The first line: what was tried, with what and when, and what it is
    /// not.
    pub fn headline(&self) -> String {
        let libraries: Vec<String> = self
            .libraries
            .iter()
            .map(|library| {
                let (path, sum) = (&library.path, library.hex());
                format!("{path} (SHA-256 {sum}; {})", library.file.words())
            })
            .collect();
        let libraries = match libraries.is_empty() {
            true => "none".to_owned(),
            false => libraries.join(", "),
        };
        let plugin = &self.plugin;
        format!(
            "kmipkit-plugin-check {}: the plugin {} {}, by {}, tried against contract {} of \
             KMIPKit-Server on {} (UTC). No KMIP was spoken: the server speaks KMIP 2.0, 2.1 and \
             3.0, and the contract knows no version of it. Libraries the plugin says it loaded: \
             {libraries}. The core of KMIPKit-Server has had no external audit.",
            self.checker, plugin.name, plugin.version, plugin.vendor, self.contract, self.date
        )
    }

    /// The report for a machine: one JSON object, in one line.
    ///
    /// `format` is 1, and changes when a field changes its meaning or goes.
    /// `outcome` is `passed`, `failed`, `not_declared` or `not_tried`, and
    /// `why` is there with the last three.
    pub fn to_json(&self) -> String {
        let checks: Vec<Value> = self
            .checks
            .iter()
            .map(|check| {
                json!({
                    "number": check.number,
                    "name": check.name,
                    "outcome": check.outcome.word(),
                    "why": check.outcome.why(),
                    "notes": check.notes,
                })
            })
            .collect();
        let libraries: Vec<Value> = self
            .libraries
            .iter()
            .map(|library| {
                json!({
                    "path": library.path,
                    "sha256": library.hex(),
                    "file": library.file.word(),
                })
            })
            .collect();
        let contracts: Vec<String> = self
            .plugin
            .contract
            .iter()
            .map(ToString::to_string)
            .collect();
        json!({
            "report": "kmipkit-plugin-check",
            "format": 1,
            "checker": self.checker,
            "contract": self.contract.to_string(),
            "kmip_spoken": false,
            "date": self.date,
            "plugin": {
                "name": self.plugin.name,
                "vendor": self.plugin.vendor,
                "version": self.plugin.version,
                "contract": contracts,
            },
            "libraries": libraries,
            "core_externally_audited": false,
            "signed": false,
            "no_check_failed": self.passed(),
            "totals": {
                "passed": self.count("passed"),
                "failed": self.count("failed"),
                "not_declared": self.count("not_declared"),
                "not_tried": self.count("not_tried"),
            },
            "checks": checks,
        })
        .to_string()
    }
}

/// What every report says after its first line.
const WHAT_IT_IS: &str = "This is what the checker saw on that day, on the machine and with the \
                          backend of whoever ran it. Nothing in it is signed. What no check looks \
                          at is in docs/contract-checks.md.";

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.headline())?;
        writeln!(f, "{WHAT_IT_IS}")?;
        for check in &self.checks {
            let word = match &check.outcome {
                Outcome::Passed => "passed",
                Outcome::Failed(_) => "FAILED",
                Outcome::Skipped(_) => "not declared",
                Outcome::NotTried(_) => "not tried",
            };
            writeln!(f, "{:>2}  {word:<12} {}", check.number, check.name)?;
            if let Some(why) = check.outcome.why() {
                writeln!(f, "                 {why}")?;
            }
            for note in &check.notes {
                writeln!(f, "                 note: {note}")?;
            }
        }
        write!(
            f,
            "{} passed, {} failed, {} not declared, {} not tried",
            self.count("passed"),
            self.count("failed"),
            self.count("not_declared"),
            self.count("not_tried")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_of_days_is_its_date() {
        for (days, day) in [
            (0, "1970-01-01"),
            (58, "1970-02-28"),
            (59, "1970-03-01"),
            (11_016, "2000-02-29"),
            (11_017, "2000-03-01"),
            (19_782, "2024-02-29"),
            (20_812, "2026-12-25"),
            (20_819, "2027-01-01"),
            (47_540, "2100-02-28"),
            (47_541, "2100-03-01"),
        ] {
            assert_eq!(date(days), day);
        }
    }
}
