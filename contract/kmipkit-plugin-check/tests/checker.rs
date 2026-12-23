//! The whole checker over the fake backend: right, and wrong in each way a
//! check is there to catch.

use std::time::Instant;

use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm, ProtectionStorageMask};
use kmipkit_plugin::{
    Backend, BackendError, CONTRACT, Call, Capabilities, Config, Context, ContractVersion,
    Destroyed, ErrorKind, Health, KeyClass, KeyFacts, KeyRef, ObjectId, Plugin, PluginInfo,
    Storage, Support,
};
use kmipkit_plugin_check::{Outcome, Report, check};
use kmipkit_plugin_fake::{FakePlugin, Fault};

fn run(plugin: &dyn Plugin) -> Report {
    check(plugin, &Config::new("{}"))
}

fn failed(report: &Report) -> Vec<u8> {
    let failed = |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Failed(_));
    report
        .checks
        .iter()
        .filter(failed)
        .map(|check| check.number)
        .collect()
}

fn skipped(report: &Report) -> Vec<u8> {
    let skipped =
        |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Skipped(_));
    report
        .checks
        .iter()
        .filter(skipped)
        .map(|check| check.number)
        .collect()
}

/// A backend that only creates AES keys: no labels, no listing, no state,
/// no encryption.
fn only_creates() -> Capabilities {
    let mut capabilities =
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 2, 4096);
    capabilities.supports = vec![Support::keys(
        Call::CreateKey,
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        &[256],
    )];
    capabilities
}

#[test]
fn the_fake_passes_the_thirteen_checks_and_none_is_skipped() {
    let report = run(&FakePlugin::new());
    assert!(report.passed(), "{report}");
    assert_eq!(report.checks.len(), 13);
    assert!(skipped(&report).is_empty(), "{report}");
    for check in &report.checks {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
        assert_eq!(check.notes, Vec::<String>::new(), "{report}");
    }
    assert_eq!(report.contract, CONTRACT);

    let text = report.to_string();
    let first = text.lines().next().unwrap();
    assert!(first.contains("contract 0.2:"), "{text}");
    assert!(first.contains("the plugin fake"), "{text}");
    assert!(text.ends_with("13 passed, 0 failed, 0 skipped"), "{text}");
}

#[test]
fn the_report_says_what_was_skipped_because_it_is_not_declared() {
    let report = run(&FakePlugin::new().with_capabilities(only_creates()));
    assert!(report.passed(), "{report}");
    assert_eq!(skipped(&report), [4, 6, 9, 10, 12, 13], "{report}");

    let text = report.to_string();
    for why in [
        "the backend declares no labels",
        "crypt is not declared",
        "the backend keeps no state of its own",
        "the backend does not list its keys",
        // Not skipped, but less was seen than with labels.
        "find_key is not declared",
    ] {
        assert!(text.contains(why), "{why}: {text}");
    }
    assert!(text.ends_with("7 passed, 0 failed, 6 skipped"), "{text}");
}

#[test]
fn a_backend_that_only_imports_is_checked_with_imported_keys() {
    let mut capabilities = only_creates();
    capabilities.supports[0].call = Call::ImportKey;
    capabilities.supports.push(Support::new(Call::ExportKey));
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert_eq!(skipped(&report), [4, 6, 9, 10, 12, 13], "{report}");
}

#[test]
fn a_backend_that_makes_no_key_passes_what_needs_none() {
    let mut capabilities = only_creates();
    capabilities.supports = vec![Support::new(Call::Random)];
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    // What is left: the declarations, the feature, the deadline.
    assert_eq!(
        skipped(&report),
        [2, 3, 4, 5, 6, 9, 10, 11, 12, 13],
        "{report}"
    );
}

#[test]
fn a_backend_that_keeps_the_key_in_the_reference_is_not_asked_to_forget_it() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.storage = Storage::InReference;
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert!(
        report.checks[4].notes[0].contains("lives in the reference"),
        "{report}"
    );
}

/// Each way of being wrong is caught by its check, and by no other.
#[test]
fn each_fault_fails_its_check() {
    let faults = [
        (Fault::ShortRandom, 1, "32 bytes"),
        (Fault::SettingsAsInternal, 1, "BadSettings"),
        (Fault::FactsDiffer, 2, "describe_key gives"),
        (Fault::ForgetsOnClose, 3, "closed and opened again"),
        (Fault::DuplicatesOnRepeat, 4, "created a second key"),
        (Fault::SecondDestroyFails, 5, "destroyed already"),
        (
            Fault::DecryptsWrong,
            6,
            "did not give back what was encrypted",
        ),
        (Fault::Unwrapped, 7, "MustUnderstand"),
        (Fault::IgnoresDeadline, 8, "after its deadline"),
        (Fault::AnyStateChange, 9, "WrongState"),
        (Fault::ListStopsEarly, 10, "0 times"),
        (Fault::OneCallAtATime, 11, "at the same time"),
        (
            Fault::SignsWithoutDer,
            12,
            "does not verify with the public key",
        ),
        (Fault::SignsAnyDigest, 12, "a digest of 20 bytes"),
        (Fault::AnySignatureIsValid, 12, "a bit changed is not valid"),
        (Fault::AnyMacIsValid, 13, "a bit changed is not valid"),
    ];
    for (fault, number, why) in faults {
        let report = run(&FakePlugin::new().with_fault(fault));
        assert!(!report.passed(), "{fault:?}: {report}");
        assert_eq!(failed(&report), [number], "{fault:?}: {report}");
        let Outcome::Failed(reason) = &report.checks[usize::from(number) - 1].outcome else {
            unreachable!()
        };
        assert!(reason.contains(why), "{fault:?}: {reason}");
    }
}

#[test]
fn a_call_that_answers_without_being_declared_fails_the_first_check() {
    // Not wrapped in `checked`, the fake answers everything it has,
    // declared or not.
    let plugin = FakePlugin::new()
        .with_capabilities(only_creates())
        .with_fault(Fault::Unwrapped);
    let report = run(&plugin);
    assert_eq!(failed(&report), [1, 7], "{report}");
    let Outcome::Failed(reason) = &report.checks[0].outcome else {
        unreachable!()
    };
    for call in [
        "import_key succeeded",
        "random succeeded",
        "create_key_pair succeeded",
        "list_keys succeeded",
    ] {
        assert!(reason.contains(call), "{reason}");
    }
}

#[test]
fn capabilities_that_contradict_themselves_fail_the_first_check() {
    let spoil: [fn(&mut Capabilities); 4] = [
        |capabilities| capabilities.max_concurrent = 0,
        |capabilities| capabilities.max_message_bytes = 0,
        |capabilities| capabilities.listing = kmipkit_plugin::Listing::No,
        |capabilities| capabilities.labels = false,
    ];
    for spoil in spoil {
        let mut capabilities = FakePlugin::full_capabilities();
        spoil(&mut capabilities);
        let report = run(&FakePlugin::new().with_capabilities(capabilities));
        assert!(failed(&report).contains(&1), "{report}");
    }
}

/// A plugin that is wrong before any check starts.
struct Broken {
    contract: ContractVersion,
    open: fn() -> Result<Box<dyn Backend>, BackendError>,
}

impl Plugin for Broken {
    fn info(&self) -> PluginInfo {
        let mut info = PluginInfo::new("broken", "nobody", "0");
        info.contract = vec![self.contract];
        info
    }
    fn open(&self, _: &Config) -> Result<Box<dyn Backend>, BackendError> {
        (self.open)()
    }
}

/// A backend that panics when asked about a key.
struct Panics;

impl Backend for Panics {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Ok
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        panic!("a defect of the plugin")
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
}

fn all_fail_with(plugin: &Broken, why: &str) {
    let report = run(plugin);
    assert_eq!(
        failed(&report),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        "{report}"
    );
    assert!(report.to_string().contains(why), "{report}");
}

fn refuses() -> Result<Box<dyn Backend>, BackendError> {
    Err(BackendError::new(ErrorKind::Unavailable, "no such device"))
}

fn panics() -> Result<Box<dyn Backend>, BackendError> {
    panic!("open is broken")
}

fn opens_the_fake() -> Result<Box<dyn Backend>, BackendError> {
    FakePlugin::new().open(&Config::new("{}"))
}

fn opens_a_backend_that_panics() -> Result<Box<dyn Backend>, BackendError> {
    Ok(Box::new(Panics))
}

#[test]
fn a_plugin_that_cannot_be_checked_fails_every_check() {
    let later = ContractVersion { major: 0, minor: 3 };
    all_fail_with(
        &Broken {
            contract: later,
            open: opens_the_fake,
        },
        "does not speak contract 0.2",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: refuses,
        },
        "the backend did not open: Unavailable: no such device",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: panics,
        },
        "the plugin panicked: open is broken",
    );
}

#[test]
fn a_backend_that_panics_fails_the_check_and_not_the_checker() {
    let report = run(&Broken {
        contract: CONTRACT,
        open: opens_a_backend_that_panics,
    });
    // The checks that ask about a key; the others end before.
    assert!(failed(&report).contains(&7), "{report}");
    assert!(
        report
            .to_string()
            .contains("the plugin panicked: a defect of the plugin"),
        "{report}"
    );
    assert_eq!(report.checks.len(), 13);
}
