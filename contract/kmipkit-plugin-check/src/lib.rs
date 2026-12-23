//! The checker a plugin of KMIPKit-Server must pass.
//!
//! [`check`] takes a plugin and its configuration, calls its backend as the
//! server would, and returns a [`Report`]: thirteen checks, each passed,
//! failed or skipped. A check is skipped when the backend does not declare
//! what it is about, and the report says so.
//!
//! It checks contract 0.2 of `kmipkit-plugin`.
//!
//! The author of a plugin runs it in a test, against a backend for tests:
//!
//! ```
//! use kmipkit_plugin::Config;
//! use kmipkit_plugin_check::check;
//! use kmipkit_plugin_fake::FakePlugin; // your plugin here
//!
//! let report = check(&FakePlugin::new(), &Config::new("{}"));
//! assert!(report.passed(), "{report}");
//! ```
//!
//! # What it does to the backend
//!
//! It creates keys, uses them and destroys them: a few dozen, never a key
//! it did not create. Their identifiers start with `kmipkit-plugin-check-`.
//! It opens the backend more than once, one after the other. A key it could
//! not destroy is named in a note of the report.
//!
//! # The checks
//!
//! 1. What is declared works, and what is not declared answers
//!    `NotSupported`. The capabilities do not contradict themselves. `open`
//!    answers `BadSettings` to settings that are not JSON, unless the plugin
//!    reads none.
//! 2. The facts `create_key` gives are what was asked, and `describe_key`
//!    gives the same, with the usage mask if the backend keeps it.
//! 3. A reference is good after the backend is closed and opened again; and
//!    after `refresh_ref`, the old one and the new one both are.
//! 4. With labels, a repeated creation answers `AlreadyExists` and creates
//!    no second key, and `find_key` finds that key and no other.
//! 5. Destroying twice is not an error, and afterwards `describe_key`
//!    answers `KeyNotFound`.
//! 6. What is encrypted decrypts to the same, whole and in pieces, and
//!    impossible parameters answer `UnsupportedParameters` or
//!    `BadParameters`. A backend with states is asked to activate the key
//!    first, as the server does.
//! 7. A call with a feature the backend does not understand answers
//!    `MustUnderstand` and creates nothing. A plugin passes it by returning
//!    its backend wrapped in `kmipkit_plugin::checked`.
//! 8. A call that arrives after its deadline returns at once and creates
//!    nothing.
//! 9. A backend with states shows a change of state in `describe_key`, and
//!    answers `WrongState` to a step that cannot be.
//! 10. `list_keys`, page by page, shows everything that was created, once.
//! 11. The backend takes `max_concurrent` calls at the same time.
//! 12. A key pair, made or imported, has its public key in its facts and is
//!     one key of the backend. What it signs, whole, as a digest and in
//!     pieces, verifies with OpenSSL and that public key. The backend
//!     says a right signature is valid, and a wrong one is not: never an
//!     error. A private key that is exported is the one that was imported.
//! 13. An HMAC-SHA256 is the one OpenSSL makes with the same key, whole and
//!     in pieces. The backend says a right one is valid, and a wrong one is
//!     not: never an error.
//!
//! # What it does not check
//!
//! It encrypts with AES only, in GCM and in CBC. It signs with RSA of 2048
//! bits, on P-256 and with Ed25519, and hashes with SHA-256 alone. It cannot
//! see whether a reference survives a restart of the machine, whether a key
//! that must not leave is really kept in, whether two MACs are compared in
//! constant time, or how a backend behaves when it is down.

mod checks;

use std::fmt;
use std::panic::{self, AssertUnwindSafe};

use kmipkit_plugin::{CONTRACT, Config, ContractVersion, Plugin, PluginInfo};

use checks::{CHECKS, Run, Stop};

/// What [`check`] found.
///
/// `Display` writes it for a person to read: a line that says what was
/// checked, a line for each check with its reason and notes, and the
/// totals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The plugin that was checked.
    pub plugin: PluginInfo,
    /// The version of the contract it was checked against.
    pub contract: ContractVersion,
    /// The thirteen checks, in order.
    pub checks: Vec<Check>,
}

/// One check of a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Its number, from 1 to 13.
    pub number: u8,
    /// What it checks.
    pub name: &'static str,
    /// How it ended.
    pub outcome: Outcome,
    /// What it could not look at, and what it left behind.
    pub notes: Vec<String>,
}

/// How a [`Check`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The backend keeps the rule.
    Passed,
    /// The backend breaks the rule; the text says how.
    Failed(String),
    /// The check does not apply to this backend; the text says what the
    /// backend does not declare.
    Skipped(String),
}

impl Report {
    /// Whether no check failed. A skipped check does not fail a plugin: it
    /// says what the backend does not do.
    pub fn passed(&self) -> bool {
        !self
            .checks
            .iter()
            .any(|check| matches!(check.outcome, Outcome::Failed(_)))
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let PluginInfo {
            name,
            version,
            vendor,
            ..
        } = &self.plugin;
        writeln!(
            f,
            "kmipkit-plugin-check, contract {}: the plugin {name} {version}, by {vendor}",
            self.contract
        )?;
        let (mut passed, mut failed, mut skipped) = (0, 0, 0);
        for check in &self.checks {
            let (word, why) = match &check.outcome {
                Outcome::Passed => {
                    passed += 1;
                    ("passed", None)
                }
                Outcome::Failed(why) => {
                    failed += 1;
                    ("FAILED", Some(why))
                }
                Outcome::Skipped(why) => {
                    skipped += 1;
                    ("skipped", Some(why))
                }
            };
            writeln!(f, "{:>2}  {word:<8} {}", check.number, check.name)?;
            if let Some(why) = why {
                writeln!(f, "             {why}")?;
            }
            for note in &check.notes {
                writeln!(f, "             note: {note}")?;
            }
        }
        write!(f, "{passed} passed, {failed} failed, {skipped} skipped")
    }
}

/// What a panic said.
fn message(panic: Box<dyn std::any::Any + Send>) -> String {
    let text = panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned());
    format!(
        "the plugin panicked: {}",
        text.as_deref().unwrap_or("with no message")
    )
}

/// Checks a plugin against the contract.
///
/// `config` is what the plugin needs to open a backend for tests: the same
/// [`Config`] the server would give it. See the [documentation of the
/// package](crate) for what the checker does to that backend and for the
/// list of checks.
///
/// It does not panic if the plugin does: the check that was running fails,
/// and says so.
pub fn check(plugin: &dyn Plugin, config: &Config) -> Report {
    let info = plugin.info();
    let mut run = if info.contract.contains(&CONTRACT) {
        panic::catch_unwind(AssertUnwindSafe(|| Run::open(plugin, config)))
            .unwrap_or_else(|panic| Err(message(panic)))
    } else {
        Err(format!(
            "the plugin does not speak contract {CONTRACT}, the one this checker checks"
        ))
    };

    let mut checks = Vec::new();
    for (number, (name, body)) in (1..).zip(CHECKS) {
        let (outcome, notes) = match &mut run {
            // Nothing can be checked: every check says why.
            Err(why) => (Outcome::Failed(why.clone()), Vec::new()),
            Ok(run) => {
                let outcome = match panic::catch_unwind(AssertUnwindSafe(|| body(run))) {
                    Ok(Ok(())) => Outcome::Passed,
                    Ok(Err(Stop::Failed(why))) => Outcome::Failed(why),
                    Ok(Err(Stop::Skipped(why))) => Outcome::Skipped(why),
                    Err(panic) => Outcome::Failed(message(panic)),
                };
                // Whatever happened, the keys of the check are destroyed.
                let _ = panic::catch_unwind(AssertUnwindSafe(|| run.clean()));
                (outcome, std::mem::take(&mut run.notes))
            }
        };
        // A backend that did not open again cannot be checked further.
        if let Some(why) = run.as_mut().ok().and_then(|run| run.closed.take()) {
            run = Err(why);
        }
        checks.push(Check {
            number,
            name,
            outcome,
            notes,
        });
    }
    Report {
        plugin: info,
        contract: CONTRACT,
        checks,
    }
}
