//! The checker a plugin of KMIPKit-Server must pass.
//!
//! [`check`] takes a plugin and its configuration, calls its backend as the
//! server would, and returns a [`Report`]: fourteen checks, each passed,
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
//! [`docs/contract-checks.md`] has every promise of the contract, with the
//! check that looks at it and the broken backend that proves the check, or
//! the reason why nothing can look.
//!
//! 1. What is declared works, and what is not declared answers
//!    `NotSupported`. The capabilities do not contradict themselves, and are
//!    the same when the backend is opened again. `open` answers
//!    `BadSettings` to settings that are not JSON, unless the plugin reads
//!    none. A library the backend says it loaded has the SHA-256 it says. A
//!    request larger than `max_message_bytes` answers `NoSpace`. Every size
//!    of a symmetric key that `create_key` is declared for is made.
//! 2. The facts `create_key` gives are what was asked, and `describe_key`
//!    gives the same, with the usage mask if the backend keeps it. A digest
//!    among them is that of the key.
//! 3. A reference is good after the backend is closed and opened again; and
//!    after `refresh_ref`, the old one and the new one both are.
//! 4. With labels, a repeated creation answers `AlreadyExists` and creates
//!    no second key, and `find_key` finds that key and no other.
//! 5. Destroying twice is not an error, and afterwards every call about
//!    the key answers `KeyNotFound`, and `find_key` does not find it.
//! 6. What is encrypted decrypts to the same, whole and in pieces, and
//!    impossible parameters answer `UnsupportedParameters` or
//!    `BadParameters`. The tag travels apart, and one that does not verify
//!    is `CryptoFailure`, as are additional data that are not the ones that
//!    were encrypted. With no IV the backend chooses one, gives it, and not
//!    the same one twice. Long data that ended is known no more. A backend
//!    with states is asked to activate the key first, as the server does.
//! 7. A call with a feature the backend does not understand answers
//!    `MustUnderstand` and creates nothing. A plugin passes it by returning
//!    its backend wrapped in `kmipkit_plugin::checked`.
//! 8. A call that arrives after its deadline returns at once, and neither
//!    creates nor destroys.
//! 9. A backend with states shows a change of state in `describe_key`,
//!    answers `WrongState` to a step that cannot be, and uses a key only
//!    while it is Active. `Deactivate` and a `Revoke` that is not a
//!    compromise both end in Deactivated.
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
//! 14. No error and no answer of all the checks before shows the material
//!     of a key that was imported or exported, the data, the tag or the MAC
//!     of a call, nor a secret of the settings ([`Options::secrets`]):
//!     as it is, in hexadecimal, in base64 or as a list of numbers.
//!
//! [`docs/contract-checks.md`]: https://github.com/garaguv/KMIPKit-Server/blob/main/docs/contract-checks.md
//!
//! # What it does not check
//!
//! It encrypts with AES only, in GCM and in CBC. It signs with RSA of 2048
//! bits, on P-256 and with Ed25519, and hashes with SHA-256 alone. It cannot
//! see whether a reference survives a restart of the machine, whether a key
//! that must not leave is really kept in, whether two MACs are compared in
//! constant time, what a plugin writes in its own log, or how a backend
//! behaves when it is down.

mod checks;
mod watch;

use std::fmt;
use std::panic::{self, AssertUnwindSafe};

use kmipkit_plugin::kmipkit::Secret;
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
    /// The fourteen checks, in order.
    pub checks: Vec<Check>,
}

/// What the author of a plugin tells the checker, besides the plugin and
/// its settings. Make one with `Options::default()` and set its fields.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct Options {
    /// The values of the settings that are secret, such as a PIN or a
    /// password, of four bytes or more. The checker looks for each in every
    /// error and every answer of the backend (check 14). One of four digits
    /// may be found by chance, in a number that is not it.
    pub secrets: Vec<Secret<String>>,
}

/// One check of a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Its number, from 1 to 14.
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
    check_with(plugin, config, &Options::default())
}

/// [`check`], with what the author has to tell ([`Options`]).
pub fn check_with(plugin: &dyn Plugin, config: &Config, options: &Options) -> Report {
    let (info, panicked) = match panic::catch_unwind(AssertUnwindSafe(|| plugin.info())) {
        Ok(info) => (info, None),
        Err(panic) => {
            // Nobody knows what it is, nor what it speaks.
            let mut nobody = PluginInfo::new("unknown", "unknown", "unknown");
            nobody.contract.clear();
            (nobody, Some(message(panic)))
        }
    };
    let mut run = if let Some(panicked) = panicked {
        Err(panicked)
    } else if info.contract.contains(&CONTRACT) {
        panic::catch_unwind(AssertUnwindSafe(|| Run::open(plugin, config, options)))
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
